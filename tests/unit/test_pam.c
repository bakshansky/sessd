/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "harness.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <jansson.h>
#include <security/pam_appl.h>
#include <security/pam_modules.h>

#include "sessd/common.h"
#include "sessd/pam_proc_identity.h"
#include "sessd/pam_sessd.h"
#include "sessd/spool.h"
#include "sessd/util_time.h"
#include "sessd/util_uuid.h"
#include "sessd/varlink.h"

#define TEST_SESSION_ID "01900000-0000-7000-8000-000000000001"
#define CONTAINER_HEX_A "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
#define CONTAINER_HEX_B "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

int sessd_varlink_client_call(const char *socket_path, int timeout_ms, const char *method,
                              json_t *parameters, json_t **response_out);
int pam_sm_open_session(pam_handle_t *pamh, int flags, int argc, const char **argv);
int pam_sm_close_session(pam_handle_t *pamh, int flags, int argc, const char **argv);

/* The test harness returns early on assertion failure; clang-analyzer reports
 * the intentionally unreachable cleanup on those paths. */
// NOLINTBEGIN(clang-analyzer-unix.Malloc,clang-analyzer-core.uninitialized.Assign)

struct fake_state {
	int         getinfo_rc;
	int         api_version;
	int         login_rc;
	const char *login_error;
	bool        login_null_response;
	int         logout_rc;
	const char *logout_error;
	bool        logout_null_response;
	int         failed_rc;
	const char *failed_error;
	bool        failed_null_response;
	int         login_calls;
	int         logout_calls;
	int         failed_calls;
	bool        last_has_pid;
	bool        last_has_use_peer_identity;
	bool        last_use_peer_identity;
	bool        last_has_timestamp_us;
	int64_t     last_timestamp_us;
	char        last_session_id[SESSD_UUID_STR_LEN];
	char        last_event_id[SESSD_UUID_STR_LEN];
	bool        last_has_session;
	bool        last_has_event;
	char        last_container[SESSD_MAX_CONTAINER_LEN];
	char        order[8][SESSD_UUID_STR_LEN];
	size_t      order_count;
};

static struct fake_state fake;

static void copy_text_value(char *destination, size_t size, const char *source);

static void
fake_reset(void)
{
	fake = (struct fake_state){ 0 };
	fake.api_version = SESSD_PAM_REQUIRED_API_VERSION;
}

static json_t *
error_response(const char *code)
{
	return json_pack("{s:s,s:{s:s}}", "error", code, "parameters", "detail", "fake");
}

static int
fake_call(void *ctx, const char *method, json_t *parameters, json_t **response_out)
{
	json_t     *pid = json_object_get(parameters, "pid");
	json_t     *use_peer_identity = json_object_get(parameters, "use_peer_identity");
	json_t     *timestamp_us = json_object_get(parameters, "timestamp_us");
	const char *session_id = json_string_value(json_object_get(parameters, "session_id"));
	const char *event_id = json_string_value(json_object_get(parameters, "event_id"));
	const char *container = json_string_value(json_object_get(parameters, "container"));

	(void)ctx;
	fake.last_has_pid = json_is_integer(pid);
	fake.last_has_use_peer_identity = json_is_boolean(use_peer_identity);
	fake.last_use_peer_identity = json_is_true(use_peer_identity);
	fake.last_has_timestamp_us = json_is_integer(timestamp_us);
	fake.last_timestamp_us =
		json_is_integer(timestamp_us) ? (int64_t)json_integer_value(timestamp_us) : 0;
	copy_text_value(fake.last_container, sizeof(fake.last_container),
	                container == NULL ? "" : container);
	fake.last_has_session = session_id != NULL && session_id[0] != '\0';
	fake.last_has_event = event_id != NULL && event_id[0] != '\0';
	copy_text_value(fake.last_session_id, sizeof(fake.last_session_id),
	                session_id == NULL ? "" : session_id);
	copy_text_value(fake.last_event_id, sizeof(fake.last_event_id),
	                event_id == NULL ? "" : event_id);

	if (strcmp(method, "org.varlink.service.GetInfo") == 0) {
		if (fake.getinfo_rc != 0) {
			return fake.getinfo_rc;
		}
		*response_out = json_pack("{s:{s:i,s:s}}", "parameters", "api_version",
		                          fake.api_version, "version", "0.1.0");
		return *response_out == NULL ? -ENOMEM : 0;
	}
	if (strcmp(method, "io.sessd.LoginConfirmed") == 0) {
		fake.login_calls += 1;
		if (fake.login_rc != 0) {
			return fake.login_rc;
		}
		if (fake.login_null_response) {
			*response_out = NULL;
			return 0;
		}
		if (fake.login_error != NULL) {
			*response_out = error_response(fake.login_error);
		} else {
			*response_out =
				json_pack("{s:{s:s,s:s,s:b}}", "parameters", "session_id",
				          TEST_SESSION_ID, "status", "confirmed", "existing", 0);
		}
		return *response_out == NULL ? -ENOMEM : 0;
	}
	if (strcmp(method, "io.sessd.Logout") == 0) {
		fake.logout_calls += 1;
		/* Mirror dispatch_logout_handler's "exactly one" contract: both or neither
		 * is rejected with InvalidArgument. Without this check a bad spool file
		 * would be dropped (or, before the fix, retained forever). */
		if (fake.last_has_session == fake.last_has_event) {
			*response_out = error_response("io.sessd.Error.InvalidArgument");
			return *response_out == NULL ? -ENOMEM : 0;
		}
		if (fake.logout_rc != 0) {
			return fake.logout_rc;
		}
		if (fake.logout_null_response) {
			*response_out = NULL;
			return 0;
		}
		*response_out = fake.logout_error == NULL ? json_object()
		                                          : error_response(fake.logout_error);
		return *response_out == NULL ? -ENOMEM : 0;
	}
	if (strcmp(method, "io.sessd.LoginFailed") == 0) {
		fake.failed_calls += 1;
		if (fake.failed_rc != 0) {
			return fake.failed_rc;
		}
		if (fake.failed_null_response) {
			*response_out = NULL;
			return 0;
		}
		*response_out = fake.failed_error == NULL
		                        ? json_pack("{s:{s:s,s:b}}", "parameters", "session_id",
		                                    TEST_SESSION_ID, "existing", 0)
		                        : error_response(fake.failed_error);
		return *response_out == NULL ? -ENOMEM : 0;
	}
	return -ENOSYS;
}

static const struct sessd_pam_client_ops fake_ops = {
	.call = fake_call,
};

static void
copy_text_value(char *destination, size_t size, const char *source)
{
	size_t length = strlen(source);
	size_t index;

	if (length >= size) {
		length = size - 1U;
	}
	for (index = 0; index < length; ++index) {
		destination[index] = source[index];
	}
	destination[length] = '\0';
}

static void
join_path(char *out, size_t size, const char *directory, const char *name)
{
	size_t directory_length = strlen(directory);
	size_t name_length = strlen(name);
	size_t position = 0;

	if (directory_length + 1U + name_length + 1U > size) {
		out[0] = '\0';
		return;
	}
	for (size_t index = 0; index < directory_length; ++index) {
		out[position++] = directory[index];
	}
	out[position++] = '/';
	for (size_t index = 0; index < name_length; ++index) {
		out[position++] = name[index];
	}
	out[position] = '\0';
}

static char *
make_directory(void)
{
	char  template[] = "/tmp/sessd-pam-test-XXXXXX";
	char *result = mkdtemp(template);

	return result == NULL ? NULL : strdup(result);
}

static void
remove_directory(const char *directory)
{
	DIR           *dir;
	struct dirent *entry;

	if (directory == NULL) {
		return;
	}
	dir = opendir(directory);
	if (dir != NULL) {
		while ((entry = readdir(dir)) != NULL) {
			if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
				continue;
			}
			{
				char   path[SESSD_MAX_PATH_LEN];
				size_t length = strlen(directory);
				size_t name_length = strlen(entry->d_name);

				if (length + name_length + 2U <= sizeof(path)) {
					for (size_t index = 0; index < length; ++index) {
						path[index] = directory[index];
					}
					path[length] = '/';
					for (size_t index = 0; index < name_length; ++index) {
						path[length + 1U + index] = entry->d_name[index];
					}
					path[length + 1U + name_length] = '\0';
					(void)unlink(path);
				}
			}
		}
		(void)closedir(dir);
	}
	(void)rmdir(directory);
}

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

static json_t *
load_single_spool_json(const char *directory)
{
	DIR           *dir = opendir(directory);
	struct dirent *entry;
	json_t        *object = NULL;

	if (dir == NULL) {
		return NULL;
	}
	while ((entry = readdir(dir)) != NULL) {
		size_t length = strlen(entry->d_name);
		char   path[SESSD_MAX_PATH_LEN];

		if (length <= 5U || strcmp(entry->d_name + length - 5U, ".json") != 0) {
			continue;
		}
		join_path(path, sizeof(path), directory, entry->d_name);
		object = json_load_file(path, JSON_REJECT_DUPLICATES, NULL);
		break;
	}
	(void)closedir(dir);
	return object;
}

static int
make_identity(struct sessd_pam_identity *identity)
{
	*identity = (struct sessd_pam_identity){ 0 };
	identity->user = "alice";
	identity->tty = "pts/1";
	identity->host = "192.0.2.10";
	identity->service = "sshd";
	identity->source_ip = "192.0.2.10";
	return 0;
}

static int
test_open_and_close(void)
{
	char                   *directory = make_directory();
	struct sessd_pam_config config = {
		.socket_path = "/tmp/not-used",
		.spool_dir = directory,
		.timeout_ms = 100,
	};
	struct sessd_pam_identity     identity;
	struct sessd_pam_session_data data;

	ASSERT_TRUE(directory != NULL);
	fake_reset();
	make_identity(&identity);
	ASSERT_EQ_INT(sessd_pam_session_open(&config, &identity, &fake_ops, &fake, &data), 0);
	ASSERT_TRUE(strcmp(data.session_id, TEST_SESSION_ID) == 0);
	ASSERT_TRUE(fake.login_calls == 1);
	ASSERT_EQ_INT((int)count_json_files(directory), 0);
	ASSERT_EQ_INT(sessd_pam_session_close(&config, &data, &identity, &fake_ops, &fake), 0);
	ASSERT_TRUE(fake.logout_calls == 1);
	/* The live logout must identify the session by session_id only. A fresh
	 * logout event_id alongside it violates the dispatcher's "exactly one"
	 * contract, so the spool file would stay behind forever. */
	ASSERT_TRUE(fake.last_has_session);
	ASSERT_TRUE(!fake.last_has_event);
	ASSERT_TRUE(strcmp(fake.last_session_id, TEST_SESSION_ID) == 0);
	ASSERT_EQ_INT((int)count_json_files(directory), 0);
	remove_directory(directory);
	free(directory);
	return 0;
}

static int
test_transient_and_replay(void)
{
	char                   *directory = make_directory();
	struct sessd_pam_config config = {
		.socket_path = "/tmp/not-used",
		.spool_dir = directory,
		.timeout_ms = 100,
	};
	struct sessd_pam_identity     identity;
	struct sessd_pam_session_data data;

	ASSERT_TRUE(directory != NULL);
	fake_reset();
	make_identity(&identity);
	fake.login_rc = -ECONNREFUSED;
	ASSERT_EQ_INT(sessd_pam_session_open(&config, &identity, &fake_ops, &fake, &data), 0);
	ASSERT_TRUE(data.session_id[0] == '\0');
	ASSERT_EQ_INT((int)count_json_files(directory), 1);

	fake.login_rc = 0;
	ASSERT_EQ_INT(sessd_pam_replay(&config, &fake_ops, &fake), 0);
	ASSERT_EQ_INT((int)count_json_files(directory), 0);
	remove_directory(directory);
	free(directory);
	return 0;
}

static int
test_permanent_and_version_skew(void)
{
	char                   *directory = make_directory();
	struct sessd_pam_config config = {
		.socket_path = "/tmp/not-used",
		.spool_dir = directory,
		.timeout_ms = 100,
	};
	struct sessd_pam_identity     identity;
	struct sessd_pam_session_data data;

	ASSERT_TRUE(directory != NULL);
	fake_reset();
	make_identity(&identity);
	fake.login_error = "io.sessd.Error.InvalidArgument";
	ASSERT_EQ_INT(sessd_pam_session_open(&config, &identity, &fake_ops, &fake, &data), 0);
	ASSERT_EQ_INT((int)count_json_files(directory), 0);
	fake.login_error = NULL;

	fake.api_version = 0;
	ASSERT_EQ_INT(sessd_pam_session_open(&config, &identity, &fake_ops, &fake, &data), 0);
	ASSERT_EQ_INT((int)count_json_files(directory), 1);
	fake.api_version = SESSD_PAM_REQUIRED_API_VERSION;
	fake.login_rc = 0;
	ASSERT_EQ_INT(sessd_pam_replay(&config, &fake_ops, &fake), 0);
	ASSERT_EQ_INT((int)count_json_files(directory), 0);
	remove_directory(directory);
	free(directory);
	return 0;
}

static int
test_logout_not_found_kept(void)
{
	char                   *directory = make_directory();
	struct sessd_pam_config config = {
		.socket_path = "/tmp/not-used",
		.spool_dir = directory,
		.timeout_ms = 100,
	};
	struct sessd_pam_identity     identity;
	struct sessd_pam_session_data data;

	ASSERT_TRUE(directory != NULL);
	fake_reset();
	make_identity(&identity);
	data = (struct sessd_pam_session_data){ 0 };
	fake.logout_error = "io.sessd.Error.NotFound";
	ASSERT_EQ_INT(sessd_pam_session_close(&config, &data, &identity, &fake_ops, &fake), 0);
	ASSERT_EQ_INT((int)count_json_files(directory), 1);
	fake.logout_error = NULL;
	ASSERT_EQ_INT(sessd_pam_replay(&config, &fake_ops, &fake), 0);
	ASSERT_EQ_INT((int)count_json_files(directory), 0);
	remove_directory(directory);
	free(directory);
	return 0;
}

static int
test_logout_invalid_argument_is_permanent(void)
{
	char                   *directory = make_directory();
	struct sessd_pam_config config = {
		.socket_path = "/tmp/not-used",
		.spool_dir = directory,
		.timeout_ms = 100,
	};
	struct sessd_pam_identity     identity;
	struct sessd_pam_session_data data;

	ASSERT_TRUE(directory != NULL);
	fake_reset();
	make_identity(&identity);
	data = (struct sessd_pam_session_data){ 0 };
	/* A malformed logout (no usable identity) is rejected permanently, so
	 * retrying is pointless: drop the spool file now, not at the 24h cleanup. */
	fake.logout_error = "io.sessd.Error.InvalidArgument";
	ASSERT_EQ_INT(sessd_pam_session_close(&config, &data, &identity, &fake_ops, &fake), 0);
	ASSERT_EQ_INT((int)count_json_files(directory), 0);
	remove_directory(directory);
	free(directory);
	return 0;
}

static int
test_logout_uses_login_event_id(void)
{
	char                   *directory = make_directory();
	struct sessd_pam_config config = {
		.socket_path = "/tmp/not-used",
		.spool_dir = directory,
		.timeout_ms = 100,
	};
	struct sessd_pam_identity     identity;
	struct sessd_pam_session_data data;

	ASSERT_TRUE(directory != NULL);
	fake_reset();
	make_identity(&identity);
	/* No session_id: the close must fall back to the login event_id from the
	 * PAM session data, never a fresh logout UUID. */
	data = (struct sessd_pam_session_data){ 0 };
	copy_text_value(data.event_id, sizeof(data.event_id),
	                "01900000-0000-7000-8000-00000000000a");
	ASSERT_EQ_INT(sessd_pam_session_close(&config, &data, &identity, &fake_ops, &fake), 0);
	ASSERT_TRUE(fake.logout_calls == 1);
	ASSERT_TRUE(!fake.last_has_session);
	ASSERT_TRUE(fake.last_has_event);
	ASSERT_TRUE(strcmp(fake.last_event_id, "01900000-0000-7000-8000-00000000000a") == 0);
	ASSERT_EQ_INT((int)count_json_files(directory), 0);
	remove_directory(directory);
	free(directory);
	return 0;
}

/* Retained only to verify the cleanup path still works for a genuine transient. */
static int
test_logout_transient_kept_until_cleanup(void)
{
	char                   *directory = make_directory();
	struct sessd_pam_config config = {
		.socket_path = "/tmp/not-used",
		.spool_dir = directory,
		.timeout_ms = 100,
	};
	struct sessd_pam_identity     identity;
	struct sessd_pam_session_data data;
	struct sessd_spool            spool;
	int64_t                       now_us = 0;
	size_t                        removed = 0;

	ASSERT_TRUE(directory != NULL);
	fake_reset();
	make_identity(&identity);
	data = (struct sessd_pam_session_data){ 0 };
	fake.logout_error = "io.sessd.Error.DatabaseUnavailable";
	ASSERT_EQ_INT(sessd_pam_session_close(&config, &data, &identity, &fake_ops, &fake), 0);
	ASSERT_EQ_INT((int)count_json_files(directory), 1);
	ASSERT_EQ_INT(sessd_pam_replay(&config, &fake_ops, &fake), 0);
	ASSERT_EQ_INT((int)count_json_files(directory), 1);
	ASSERT_EQ_INT(sessd_spool_init(&spool, directory), 0);
	ASSERT_EQ_INT(sessd_time_now_us(&now_us), 0);
	ASSERT_EQ_INT(
		sessd_spool_cleanup(&spool, now_us + INT64_C(2) * INT64_C(86400000000), &removed),
		0);
	ASSERT_TRUE(removed == 1);
	ASSERT_EQ_INT((int)count_json_files(directory), 0);
	remove_directory(directory);
	free(directory);
	return 0;
}

static enum sessd_spool_result
order_dispatch(void *ctx, const struct sessd_spool_event *event)
{
	struct fake_state *state = ctx;

	if (state->order_count < SESSD_ARRAY_SIZE(state->order)) {
		copy_text_value(state->order[state->order_count], sizeof(state->order[0]),
		                event->event_id);
		state->order_count += 1U;
	}
	return SESSD_SPOOL_SUCCESS;
}

static enum sessd_spool_result
transient_down_dispatch(void *ctx, const struct sessd_spool_event *event)
{
	(void)ctx;
	(void)event;
	return SESSD_SPOOL_TRANSIENT_DOWN;
}

static enum sessd_spool_result
transient_other_dispatch(void *ctx, const struct sessd_spool_event *event)
{
	(void)ctx;
	(void)event;
	return SESSD_SPOOL_TRANSIENT_OTHER;
}

static int
test_spool_ordering_and_cleanup(void)
{
	char                    *directory = make_directory();
	struct sessd_spool       spool;
	struct sessd_spool_event event;
	char                     first[SESSD_UUID_STR_LEN];
	char                     second[SESSD_UUID_STR_LEN];
	size_t                   removed = 0;

	ASSERT_TRUE(directory != NULL);
	fake_reset();
	ASSERT_EQ_INT(sessd_spool_init(&spool, directory), 0);
	ASSERT_EQ_INT(sessd_uuid_v7(first), 0);
	ASSERT_EQ_INT(sessd_uuid_v7(second), 0);
	for (int index = 0; index < 2; ++index) {
		event = (struct sessd_spool_event){ 0 };
		event.version = SESSD_SPOOL_EVENT_VERSION;
		event.kind = SESSD_SPOOL_LOGIN_CONFIRMED;
		copy_text_value(event.event_id, sizeof(event.event_id),
		                index == 0 ? first : second);
		copy_text_value(event.user, sizeof(event.user), "alice");
		event.timestamp_us = 1000;
		ASSERT_EQ_INT(sessd_spool_write(&spool, &event), 0);
	}
	ASSERT_EQ_INT(sessd_spool_replay(&spool, order_dispatch, &fake, NULL), 0);
	ASSERT_EQ_INT((int)fake.order_count, 2);
	ASSERT_TRUE(strcmp(fake.order[0], first) == 0);
	ASSERT_TRUE(strcmp(fake.order[1], second) == 0);

	/* A transient-down event stays for seven days: the daemon may come back,
	 * so dropping it on the first failure would lose the login. */
	event = (struct sessd_spool_event){ 0 };
	event.version = SESSD_SPOOL_EVENT_VERSION;
	event.kind = SESSD_SPOOL_LOGOUT;
	ASSERT_EQ_INT(sessd_uuid_v7(event.event_id), 0);
	copy_text_value(event.user, sizeof(event.user), "alice");
	event.timestamp_us = 2000;
	ASSERT_EQ_INT(sessd_spool_write(&spool, &event), 0);
	ASSERT_EQ_INT(sessd_spool_replay(&spool, transient_down_dispatch, NULL, NULL), 0);
	ASSERT_EQ_INT((int)count_json_files(directory), 1);
	{
		int64_t event_time = 0;

		ASSERT_EQ_INT(sessd_spool_event_time_us(event.event_id, &event_time), 0);
		ASSERT_EQ_INT(
			sessd_spool_cleanup(&spool, event_time + INT64_C(86400000000), &removed),
			0);
		ASSERT_TRUE(removed == 0);
		ASSERT_EQ_INT(sessd_spool_cleanup(&spool,
		                                  event_time + INT64_C(8) * INT64_C(86400000000),
		                                  &removed),
		              0);
		ASSERT_TRUE(removed == 1);
		ASSERT_EQ_INT((int)count_json_files(directory), 0);
	}

	/* A non-down transient is cleaned after 24 hours: unlike the down case,
	 * another client is assumed to have handled it by then. */
	event = (struct sessd_spool_event){ 0 };
	event.version = SESSD_SPOOL_EVENT_VERSION;
	event.kind = SESSD_SPOOL_LOGOUT;
	ASSERT_EQ_INT(sessd_uuid_v7(event.event_id), 0);
	copy_text_value(event.user, sizeof(event.user), "alice");
	ASSERT_EQ_INT(sessd_spool_write(&spool, &event), 0);
	ASSERT_EQ_INT(sessd_spool_replay(&spool, transient_other_dispatch, NULL, NULL), 0);
	{
		int64_t event_time = 0;

		ASSERT_EQ_INT(sessd_spool_event_time_us(event.event_id, &event_time), 0);
		ASSERT_EQ_INT(sessd_spool_cleanup(
				      &spool, event_time + INT64_C(86400000000) + INT64_C(1000000),
				      &removed),
		              0);
		ASSERT_TRUE(removed == 1);
		ASSERT_EQ_INT((int)count_json_files(directory), 0);
	}
	remove_directory(directory);
	free(directory);
	return 0;
}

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

static void
make_module_arg(char *out, size_t size, const char *key, const char *value)
{
	size_t key_length = strlen(key);
	size_t value_length = strlen(value);
	size_t position = 0;

	if (key_length + value_length + 1U > size) {
		out[0] = '\0';
		return;
	}
	for (size_t index = 0; index < key_length; ++index) {
		out[position++] = key[index];
	}
	for (size_t index = 0; index < value_length; ++index) {
		out[position++] = value[index];
	}
	out[position] = '\0';
}

static void
server_write(int fd, const char *body)
{
	size_t length = strlen(body) + 1U;
	size_t sent = 0;

	while (sent < length) {
		ssize_t written = write(fd, body + sent, length - sent);

		if (written < 0) {
			if (errno == EINTR) {
				continue;
			}
			_exit(1);
		}
		if (written == 0) {
			_exit(1);
		}
		sent += (size_t)written;
	}
}

static pid_t
start_fake_server(int listener, int connections, int api_version)
{
	pid_t child = fork();

	if (child == 0) {
		for (int index = 0; index < connections; ++index) {
			char   buffer[4096];
			size_t total = 0;
			int    client = accept(listener, NULL, NULL);

			if (client < 0) {
				_exit(1);
			}
			while (total + 1U < sizeof(buffer)) {
				ssize_t count =
					read(client, buffer + total, sizeof(buffer) - total - 1U);

				if (count <= 0) {
					break;
				}
				total += (size_t)count;
				bool complete = false;

				for (size_t position = 0; position < total; ++position) {
					if (buffer[position] == '\0') {
						complete = true;
						break;
					}
				}
				if (complete) {
					break;
				}
			}
			if (total > sizeof(buffer) - 1U) {
				total = sizeof(buffer) - 1U;
			}
			buffer[total] = '\0';
			if (strstr(buffer, "GetInfo") != NULL) {
				if (api_version >= 2) {
					server_write(client, "{\"parameters\":{\"api_version\":2,"
					                     "\"version\":\"0.1.0\"}}");
				} else {
					server_write(client, "{\"parameters\":{\"api_version\":1,"
					                     "\"version\":\"0.1.0\"}}");
				}
			} else if (strstr(buffer, "LoginConfirmed") != NULL) {
				server_write(client,
				             "{\"parameters\":{\"session_id\":\"" TEST_SESSION_ID
				             "\",\"status\":\"confirmed\",\"existing\":false}}");
			} else if (strstr(buffer, "Logout") != NULL) {
				server_write(client, "{\"parameters\":{}}");
			} else {
				server_write(client,
				             "{\"error\":\"io.sessd.Error.InvalidArgument\"}");
			}
			(void)close(client);
		}
		(void)close(listener);
		_exit(0);
	}
	return child;
}

static void
wait_server(pid_t child)
{
	int status = 0;

	for (int attempt = 0; attempt < 100; ++attempt) {
		pid_t result = waitpid(child, &status, WNOHANG);

		if (result == child) {
			return;
		}
		{
			struct timespec delay = { 0, 10000000L };
			while (nanosleep(&delay, &delay) != 0 && errno == EINTR) {
			}
		}
	}
	(void)kill(child, SIGKILL);
	(void)waitpid(child, &status, 0);
}

static int
make_server_depth(const char *path, int depth)
{
	struct sockaddr_un address = { 0 };
	int                fd;

	fd = socket(AF_UNIX, SOCK_STREAM, 0);
	ASSERT_TRUE(fd >= 0);
	address.sun_family = AF_UNIX;
	copy_text_value(address.sun_path, sizeof(address.sun_path), path);
	ASSERT_EQ_INT(bind(fd, (const struct sockaddr *)&address, sizeof(address)), 0);
	ASSERT_EQ_INT(listen(fd, depth), 0);
	return fd;
}

static int
make_server(const char *path)
{
	return make_server_depth(path, 4);
}

static int
test_varlink_client(void)
{
	char               template[] = "/tmp/sessd-varlink-client-XXXXXX";
	char              *directory = mkdtemp(template);
	char               path[SESSD_MAX_PATH_LEN];
	struct sockaddr_un address = { 0 };
	json_t            *response = NULL;
	json_t            *parameters = json_object();
	int                listener;
	pid_t              child;
	int                rc;

	ASSERT_TRUE(directory != NULL);
	join_path(path, sizeof(path), directory, "io.sessd");
	listener = make_server(path);
	child = fork();
	ASSERT_TRUE(child >= 0);
	if (child == 0) {
		int     client = accept(listener, NULL, NULL);
		char    buffer[1024];
		ssize_t count;
		size_t  total = 0;

		json_decref(parameters);
		(void)close(listener);
		if (client < 0) {
			_exit(1);
		}
		while (total + 1U < sizeof(buffer)) {
			count = read(client, buffer + total, sizeof(buffer) - total - 1U);
			if (count <= 0) {
				break;
			}
			total += (size_t)count;
			{
				bool complete = false;

				for (size_t index = 0; index < total && index < sizeof(buffer);
				     ++index) {
					if (buffer[index] == '\0') {
						complete = true;
						break;
					}
				}
				if (complete) {
					break;
				}
			}
		}
		static const char reply[] = "{\"parameters\":{\"ok\":true}}";
		ssize_t           written = write(client, reply, sizeof(reply));

		if (written != (ssize_t)sizeof(reply)) {
			_exit(1);
		}
		(void)close(client);
		_exit(0);
	}
	(void)close(listener);
	address.sun_family = AF_UNIX;
	copy_text_value(address.sun_path, sizeof(address.sun_path), path);
	rc = sessd_varlink_client_call(path, 2000, "test.Method", parameters, &response);
	json_decref(parameters);
	ASSERT_EQ_INT(rc, 0);
	ASSERT_TRUE(json_is_true(json_object_get(json_object_get(response, "parameters"), "ok")));
	json_decref(response);
	ASSERT_TRUE(waitpid(child, NULL, 0) == child);
	(void)unlink(path);
	(void)rmdir(directory);
	return 0;
}

static int
test_varlink_client_timeout(void)
{
	char    template[] = "/tmp/sessd-varlink-timeout-XXXXXX";
	char   *directory = mkdtemp(template);
	char    path[SESSD_MAX_PATH_LEN];
	json_t *response = NULL;
	json_t *parameters = json_object();
	int     listener;
	pid_t   child;
	int     rc;

	ASSERT_TRUE(directory != NULL);
	join_path(path, sizeof(path), directory, "io.sessd");
	listener = make_server(path);
	child = fork();
	ASSERT_TRUE(child >= 0);
	if (child == 0) {
		int client = accept(listener, NULL, NULL);

		(void)close(listener);
		json_decref(parameters);
		if (client < 0) {
			_exit(1);
		}
		sleep(2);
		(void)close(client);
		_exit(0);
	}
	(void)close(listener);
	rc = sessd_varlink_client_call(path, 100, "test.Method", parameters, &response);
	json_decref(parameters);
	ASSERT_EQ_INT(rc, -ETIMEDOUT);
	(void)kill(child, SIGKILL);
	ASSERT_TRUE(waitpid(child, NULL, 0) == child);
	(void)unlink(path);
	(void)rmdir(directory);
	return 0;
}

static int
test_pam_authfail_and_setcred(void)
{
	char           *directory = make_directory();
	char            socket_path[SESSD_MAX_PATH_LEN];
	char            socket_arg[SESSD_MAX_PATH_LEN + 32];
	char            spool_arg[SESSD_MAX_PATH_LEN + 32];
	const char     *argv_no_authfail[1];
	const char     *argv_authfail[4];
	struct pam_conv conv = { .conv = conversation, .appdata_ptr = NULL };
	pam_handle_t   *pamh = NULL;

	ASSERT_TRUE(directory != NULL);
	join_path(socket_path, sizeof(socket_path), directory, "missing-socket");
	ASSERT_TRUE(socket_path[0] != '\0');
	make_module_arg(socket_arg, sizeof(socket_arg), "socket_path=", socket_path);
	make_module_arg(spool_arg, sizeof(spool_arg), "spool_dir=", directory);
	argv_no_authfail[0] = "timeout_ms=50";
	argv_authfail[0] = socket_arg;
	argv_authfail[1] = spool_arg;
	argv_authfail[2] = "timeout_ms=50";
	argv_authfail[3] = "authfail";

	ASSERT_EQ_INT(pam_start("sessd-test", "alice", &conv, &pamh), PAM_SUCCESS);
	ASSERT_EQ_INT(pam_set_item(pamh, PAM_TTY, "pts/7"), PAM_SUCCESS);
	ASSERT_EQ_INT(pam_set_item(pamh, PAM_RHOST, "198.51.100.7"), PAM_SUCCESS);
	ASSERT_EQ_INT(pam_sm_authenticate(pamh, 0, 1, argv_no_authfail), PAM_IGNORE);
	ASSERT_EQ_INT((int)count_json_files(directory), 0);

	/* authfail always ignores the authentication result but still spools the
	 * failed attempt when the daemon socket is missing. */
	ASSERT_EQ_INT(pam_sm_authenticate(pamh, 0, 4, argv_authfail), PAM_IGNORE);
	ASSERT_EQ_INT((int)count_json_files(directory), 1);
	ASSERT_EQ_INT(pam_sm_setcred(pamh, 0, 0, NULL), PAM_SUCCESS);
	ASSERT_EQ_INT(pam_end(pamh, PAM_SUCCESS), PAM_SUCCESS);

	remove_directory(directory);
	free(directory);
	return 0;
}

static int
test_pam_hooks(void)
{
	char           *directory = make_directory();
	char            path[SESSD_MAX_PATH_LEN];
	char            socket_arg[SESSD_MAX_PATH_LEN + 32];
	char            spool_arg[SESSD_MAX_PATH_LEN + 32];
	const char     *argv[3];
	struct pam_conv conv = { .conv = conversation, .appdata_ptr = NULL };
	pam_handle_t   *pamh = NULL;
	int             listener;
	pid_t           child;

	ASSERT_TRUE(directory != NULL);
	join_path(path, sizeof(path), directory, "io.sessd");
	listener = make_server(path);
	child = start_fake_server(listener, 6, 1);
	(void)close(listener);
	ASSERT_TRUE(child >= 0);
	make_module_arg(socket_arg, sizeof(socket_arg), "socket_path=", path);
	make_module_arg(spool_arg, sizeof(spool_arg), "spool_dir=", directory);
	argv[0] = socket_arg;
	argv[1] = spool_arg;
	argv[2] = "timeout_ms=500";

	ASSERT_EQ_INT(pam_start("sessd-test", "alice", &conv, &pamh), PAM_SUCCESS);
	ASSERT_EQ_INT(pam_set_item(pamh, PAM_TTY, "pts/9"), PAM_SUCCESS);
	ASSERT_EQ_INT(pam_set_item(pamh, PAM_RHOST, "192.0.2.55"), PAM_SUCCESS);
	ASSERT_EQ_INT(pam_set_item(pamh, PAM_RUSER, "bob"), PAM_SUCCESS);
	ASSERT_EQ_INT(pam_sm_open_session(pamh, 0, 3, argv), PAM_SUCCESS);
	ASSERT_EQ_INT((int)count_json_files(directory), 0);
	ASSERT_EQ_INT(pam_sm_close_session(pamh, 0, 3, argv), PAM_SUCCESS);
	ASSERT_EQ_INT((int)count_json_files(directory), 0);
	ASSERT_EQ_INT(pam_end(pamh, PAM_SUCCESS), PAM_SUCCESS);
	wait_server(child);
	(void)unlink(path);
	remove_directory(directory);
	free(directory);
	return 0;
}

static int
test_pam_hooks_version_skew(void)
{
	char           *directory = make_directory();
	char            path[SESSD_MAX_PATH_LEN];
	char            socket_arg[SESSD_MAX_PATH_LEN + 32];
	char            spool_arg[SESSD_MAX_PATH_LEN + 32];
	const char     *argv[3];
	struct pam_conv conv = { .conv = conversation, .appdata_ptr = NULL };
	pam_handle_t   *pamh = NULL;
	int             listener;
	pid_t           child;

	ASSERT_TRUE(directory != NULL);
	join_path(path, sizeof(path), directory, "io.sessd");
	listener = make_server(path);
	child = start_fake_server(listener, 2, 2);
	(void)close(listener);
	ASSERT_TRUE(child >= 0);
	make_module_arg(socket_arg, sizeof(socket_arg), "socket_path=", path);
	make_module_arg(spool_arg, sizeof(spool_arg), "spool_dir=", directory);
	argv[0] = socket_arg;
	argv[1] = spool_arg;
	argv[2] = "timeout_ms=500";

	ASSERT_EQ_INT(pam_start("sessd-test", "alice", &conv, &pamh), PAM_SUCCESS);
	ASSERT_EQ_INT(pam_set_item(pamh, PAM_TTY, "ssh"), PAM_SUCCESS);
	ASSERT_EQ_INT(pam_sm_open_session(pamh, 0, 3, argv), PAM_SUCCESS);
	ASSERT_EQ_INT((int)count_json_files(directory), 1);
	ASSERT_EQ_INT(pam_end(pamh, PAM_SUCCESS), PAM_SUCCESS);
	wait_server(child);
	(void)unlink(path);
	remove_directory(directory);
	free(directory);
	return 0;
}

static int
test_pam_close_without_data(void)
{
	char           *directory = make_directory();
	char            path[SESSD_MAX_PATH_LEN];
	char            socket_arg[SESSD_MAX_PATH_LEN + 32];
	char            spool_arg[SESSD_MAX_PATH_LEN + 32];
	const char     *argv[3];
	struct pam_conv conv = { .conv = conversation, .appdata_ptr = NULL };
	pam_handle_t   *pamh = NULL;
	int             listener;
	pid_t           child;

	ASSERT_TRUE(directory != NULL);
	join_path(path, sizeof(path), directory, "io.sessd");
	listener = make_server(path);
	child = start_fake_server(listener, 3, 1);
	(void)close(listener);
	ASSERT_TRUE(child >= 0);
	make_module_arg(socket_arg, sizeof(socket_arg), "socket_path=", path);
	make_module_arg(spool_arg, sizeof(spool_arg), "spool_dir=", directory);
	argv[0] = socket_arg;
	argv[1] = spool_arg;
	argv[2] = "timeout_ms=500";

	ASSERT_EQ_INT(pam_start("sessd-test", "alice", &conv, &pamh), PAM_SUCCESS);
	ASSERT_EQ_INT(pam_set_item(pamh, PAM_TTY, "tty1"), PAM_SUCCESS);
	ASSERT_EQ_INT(pam_sm_close_session(pamh, 0, 3, argv), PAM_SUCCESS);
	ASSERT_EQ_INT((int)count_json_files(directory), 0);
	ASSERT_EQ_INT(pam_end(pamh, PAM_SUCCESS), PAM_SUCCESS);
	wait_server(child);
	(void)unlink(path);
	remove_directory(directory);
	free(directory);
	return 0;
}

static int
write_raw_file(const char *directory, const char *name, const char *content)
{
	char    path[SESSD_MAX_PATH_LEN];
	size_t  length = strlen(content);
	ssize_t written;
	int     fd;

	join_path(path, sizeof(path), directory, name);
	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd < 0) {
		return -errno;
	}
	written = write(fd, content, length);
	(void)close(fd);
	return written == (ssize_t)length ? 0 : -EIO;
}

static int
test_spool_edge_cases(void)
{
	char                           *directory = make_directory();
	char                            file_path[SESSD_MAX_PATH_LEN];
	char                            event_id[SESSD_UUID_STR_LEN];
	char                            json[SESSD_MAX_PATH_LEN];
	char                            long_path[SESSD_MAX_PATH_LEN + 1U];
	struct sessd_spool              spool;
	struct sessd_spool_event        event;
	struct sessd_spool_replay_stats stats = { 0 };
	size_t                          removed = 0;
	int64_t                         event_time = 0;

	ASSERT_TRUE(directory != NULL);
	for (size_t index = 0; index < SESSD_MAX_PATH_LEN; ++index) {
		long_path[index] = 'a';
	}
	long_path[SESSD_MAX_PATH_LEN] = '\0';
	ASSERT_EQ_INT(sessd_spool_init(NULL, directory), -EINVAL);
	ASSERT_EQ_INT(sessd_spool_init(&spool, NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_spool_init(&spool, ""), -EINVAL);
	ASSERT_EQ_INT(sessd_spool_init(&spool, long_path), -ENAMETOOLONG);
	ASSERT_EQ_INT(sessd_spool_remove(NULL, "x"), -EINVAL);
	ASSERT_EQ_INT(sessd_spool_cleanup(NULL, 0, NULL), -EINVAL);

	join_path(file_path, sizeof(file_path), directory, "not-a-directory");
	ASSERT_EQ_INT(write_raw_file(directory, "not-a-directory", "x"), 0);
	ASSERT_EQ_INT(sessd_spool_init(&spool, file_path), -ENOTDIR);
	(void)unlink(file_path);

	ASSERT_EQ_INT(sessd_spool_init(&spool, directory), 0);
	event = (struct sessd_spool_event){ 0 };
	event.version = SESSD_SPOOL_EVENT_VERSION;
	event.kind = SESSD_SPOOL_LOGIN_CONFIRMED;
	ASSERT_EQ_INT(sessd_uuid_v7(event.event_id), 0);
	copy_text_value(event.user, sizeof(event.user), "alice");
	ASSERT_EQ_INT(sessd_spool_write(NULL, &event), -EINVAL);
	ASSERT_EQ_INT(sessd_spool_write(&spool, NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_spool_remove(&spool, NULL), -EINVAL);
	{
		char dir_name[SESSD_UUID_STR_LEN + 5U];

		copy_text_value(dir_name, sizeof(dir_name), event.event_id);
		copy_text_value(dir_name + strlen(dir_name), sizeof(dir_name) - strlen(dir_name),
		                ".json");
		join_path(file_path, sizeof(file_path), directory, dir_name);
		ASSERT_EQ_INT(mkdir(file_path, 0700), 0);
		ASSERT_EQ_INT(sessd_spool_write(&spool, &event), -EINVAL);
		ASSERT_EQ_INT(rmdir(file_path), 0);
	}
	ASSERT_EQ_INT(sessd_spool_write(&spool, &event), 0);
	ASSERT_EQ_INT(sessd_spool_write(&spool, &event), 0);
	ASSERT_EQ_INT((int)count_json_files(directory), 1);
	ASSERT_EQ_INT(sessd_spool_write(&spool, &(struct sessd_spool_event){ 0 }), -EINVAL);

	/* Corrupt events are removed: nobody can parse them. A newer version is
	 * kept untouched, so a newer daemon can still read it after an upgrade. */
	ASSERT_EQ_INT(write_raw_file(directory, "corrupt.json", "not json"), 0);
	ASSERT_EQ_INT(sessd_spool_replay(&spool, order_dispatch, &fake, &stats), 0);
	ASSERT_EQ_INT((int)count_json_files(directory), 0);

	ASSERT_EQ_INT(sessd_uuid_v7(event_id), 0);
	join_path(file_path, sizeof(file_path), directory, "newer.json");
	copy_text_value(json, sizeof(json),
	                "{\"version\":2,\"kind\":\"login_confirmed\",\"event_id\":\"");
	{
		size_t      used = strlen(json);
		size_t      id_length = strlen(event_id);
		const char *suffix = "\",\"user\":\"alice\"}";
		size_t      suffix_length = strlen(suffix);

		ASSERT_TRUE(used + id_length + suffix_length + 1U <= sizeof(json));
		for (size_t index = 0; index < id_length; ++index) {
			json[used + index] = event_id[index];
		}
		used += id_length;
		for (size_t index = 0; index < suffix_length; ++index) {
			json[used + index] = suffix[index];
		}
		json[used + suffix_length] = '\0';
	}
	ASSERT_EQ_INT(write_raw_file(directory, "newer.json", json), 0);
	ASSERT_EQ_INT(sessd_spool_replay(&spool, order_dispatch, &fake, &stats), 0);
	ASSERT_EQ_INT((int)count_json_files(directory), 1);

	/* Unattempted events are not aged out, or a busy daemon could lose work;
	 * attempted transient ones are, to avoid endless retries. */
	event = (struct sessd_spool_event){ 0 };
	event.version = SESSD_SPOOL_EVENT_VERSION;
	event.kind = SESSD_SPOOL_LOGIN_CONFIRMED;
	ASSERT_EQ_INT(sessd_uuid_v7(event.event_id), 0);
	copy_text_value(event.user, sizeof(event.user), "alice");
	ASSERT_EQ_INT(sessd_spool_write(&spool, &event), 0);
	ASSERT_EQ_INT(sessd_spool_event_time_us(event.event_id, &event_time), 0);
	ASSERT_EQ_INT(sessd_spool_cleanup(&spool, event_time + INT64_C(8) * INT64_C(86400000000),
	                                  &removed),
	              0);
	ASSERT_TRUE(removed == 0);
	ASSERT_EQ_INT(sessd_spool_replay(&spool, transient_other_dispatch, NULL, NULL), 0);
	ASSERT_EQ_INT(sessd_spool_cleanup(&spool,
	                                  event_time + INT64_C(86400000000) + INT64_C(1000000),
	                                  &removed),
	              0);
	ASSERT_TRUE(removed == 1);

	ASSERT_EQ_INT(sessd_spool_event_time_us("bad", &event_time), -EINVAL);
	ASSERT_EQ_INT(
		sessd_spool_event_time_us("000000000000700080000000000000000000", &event_time),
		-EINVAL);
	ASSERT_EQ_INT(sessd_spool_remove(&spool, "missing"), 0);
	ASSERT_EQ_INT(sessd_spool_replay(NULL, order_dispatch, NULL, NULL), -EINVAL);

	/* Minimal documents cover optional fields: absent ones must not break
	 * parsing. Wrong types are corrupt and rejected. */
	ASSERT_EQ_INT(sessd_uuid_v7(event_id), 0);
	copy_text_value(json, sizeof(json),
	                "{\"version\":1,\"kind\":\"login_confirmed\",\"event_id\":\"");
	{
		size_t      used = strlen(json);
		size_t      id_length = strlen(event_id);
		const char *suffix = "\",\"user\":\"a\"}";
		size_t      suffix_length = strlen(suffix);

		for (size_t index = 0; index < id_length; ++index) {
			json[used + index] = event_id[index];
		}
		used += id_length;
		for (size_t index = 0; index < suffix_length; ++index) {
			json[used + index] = suffix[index];
		}
		json[used + suffix_length] = '\0';
	}
	ASSERT_EQ_INT(write_raw_file(directory, "minimal.json", json), 0);
	ASSERT_EQ_INT(write_raw_file(directory, "bad-type.json",
	                             "{\"version\":1,\"kind\":\"login_confirmed\","
	                             "\"event_id\":\"01900000-0000-7000-8000-000000000002\","
	                             "\"user\":\"a\",\"pid\":\"x\"}"),
	              0);
	ASSERT_EQ_INT(sessd_spool_replay(&spool, order_dispatch, &fake, &stats), 0);

	(void)remove_directory(directory);
	ASSERT_EQ_INT(sessd_spool_replay(&spool, order_dispatch, &fake, &stats), -ENOENT);
	free(directory);
	return 0;
}

/* The "nobody" uid is 65534 on glibc and 99 on Alpine/musl. A host without
 * that account cannot exercise foreign-uid trust checks, so the dedicated
 * cases skip explicitly instead of asserting on a hardcoded uid. */
static bool
nobody_ids(uid_t *uid, gid_t *gid)
{
	struct passwd *account = getpwnam("nobody");

	if (account == NULL) {
		return false;
	}
	if (uid != NULL) {
		*uid = account->pw_uid;
	}
	if (gid != NULL) {
		*gid = account->pw_gid;
	}
	return true;
}

static int
test_spool_directory_security(void)
{
	char              *directory = make_directory();
	char               link_path[SESSD_MAX_PATH_LEN];
	struct sessd_spool spool;
	struct stat        info;

	ASSERT_TRUE(directory != NULL);
	ASSERT_EQ_INT(chmod(directory, 0777), 0);
	ASSERT_EQ_INT(sessd_spool_init(&spool, directory), 0);
	ASSERT_EQ_INT(stat(directory, &info), 0);
	ASSERT_EQ_INT((int)(info.st_mode & (mode_t)0777U), 0700);

	join_path(link_path, sizeof(link_path), directory, "spool-link");
	ASSERT_TRUE(link_path[0] != '\0');
	ASSERT_EQ_INT(symlink(directory, link_path), 0);
	ASSERT_EQ_INT(sessd_spool_init(&spool, link_path), -ELOOP);
	ASSERT_EQ_INT(unlink(link_path), 0);

	/* Ownership must be checked before chmod, or root could be tricked into
	 * chmod-ing a directory it does not own. Root creates a foreign-owned
	 * directory here; non-root uses a root-owned read-only one. */
	if (geteuid() == 0) {
		uid_t uid = 0;
		gid_t gid = 0;

		TEST_SKIP_IF(!nobody_ids(&uid, &gid));
		ASSERT_EQ_INT(chown(directory, uid, gid), 0);
		ASSERT_EQ_INT(sessd_spool_init(&spool, directory), -EACCES);
		ASSERT_EQ_INT(chown(directory, 0, 0), 0);
	} else {
		ASSERT_EQ_INT(sessd_spool_init(&spool, "/proc/sys"), -EACCES);
	}

	remove_directory(directory);
	free(directory);
	return 0;
}

static int
test_spool_trust_boundary(void)
{
	char                           *directory = make_directory();
	char                            json[SESSD_MAX_PATH_LEN];
	char                            event_id[SESSD_UUID_STR_LEN];
	struct sessd_spool              spool;
	struct sessd_spool_replay_stats stats = { 0 };

	ASSERT_TRUE(directory != NULL);
	ASSERT_EQ_INT(sessd_spool_init(&spool, directory), 0);

	/* An in-file id that disagrees with the file name is dropped before
	 * dispatch: otherwise one file could impersonate another session, since
	 * the name is what the remove path uses. */
	ASSERT_EQ_INT(sessd_uuid_v7(event_id), 0);
	(void)snprintf(json, sizeof(json),
	               "{\"version\":1,\"kind\":\"login_confirmed\",\"event_id\":\"%s\","
	               "\"user\":\"alice\"}",
	               event_id);
	ASSERT_EQ_INT(write_raw_file(directory, "mismatch.json", json), 0);
	ASSERT_EQ_INT(sessd_spool_replay(&spool, order_dispatch, &fake, &stats), 0);
	ASSERT_EQ_INT((int)count_json_files(directory), 0);

	/* Numeric ranges: a negative timestamp is corrupt. */
	ASSERT_EQ_INT(sessd_uuid_v7(event_id), 0);
	(void)snprintf(json, sizeof(json),
	               "{\"version\":1,\"kind\":\"login_confirmed\",\"event_id\":\"%s\","
	               "\"user\":\"alice\",\"timestamp_us\":-1}",
	               event_id);
	ASSERT_EQ_INT(sessd_spool_parse_event(json, &(struct sessd_spool_event){ 0 }), -EINVAL);

	/* Legacy process-identity keys are strictly rejected so an old or forged
	 * spool file is dropped as corrupt rather than silently ignored. */
	{
		static const char *const legacy[] = { "\"pid\":4242", "\"pid_start_ticks\":7",
		                                      "\"use_peer_pid\":true",
		                                      "\"boot_id\":\"boot-a\"" };

		for (size_t index = 0; index < SESSD_ARRAY_SIZE(legacy); ++index) {
			ASSERT_EQ_INT(sessd_uuid_v7(event_id), 0);
			(void)snprintf(
				json, sizeof(json),
				"{\"version\":1,\"kind\":\"login_confirmed\",\"event_id\":\"%s\","
				"\"user\":\"alice\",%s}",
				event_id, legacy[index]);
			ASSERT_EQ_INT(
				sessd_spool_parse_event(json, &(struct sessd_spool_event){ 0 }),
				-EINVAL);
			ASSERT_EQ_INT(write_raw_file(directory, "legacy.json", json), 0);
			stats = (struct sessd_spool_replay_stats){ 0 };
			ASSERT_EQ_INT(sessd_spool_replay(&spool, order_dispatch, &fake, &stats), 0);
			ASSERT_EQ_INT((int)stats.processed, 1);
			ASSERT_EQ_INT((int)count_json_files(directory), 0);
		}
	}

	/* A file owned by a different unprivileged uid is rejected at the trust
	 * boundry. Only root can construct this case. */
	if (geteuid() == 0) {
		char        path[SESSD_MAX_PATH_LEN];
		struct stat info;
		uid_t       uid = 0;
		gid_t       gid = 0;

		TEST_SKIP_IF(!nobody_ids(&uid, &gid));
		ASSERT_EQ_INT(sessd_uuid_v7(event_id), 0);
		(void)snprintf(json, sizeof(json),
		               "{\"version\":1,\"kind\":\"login_confirmed\",\"event_id\":\"%s\","
		               "\"user\":\"alice\"}",
		               event_id);
		ASSERT_EQ_INT(write_raw_file(directory, "foreign.json", json), 0);
		join_path(path, sizeof(path), directory, "foreign.json");
		ASSERT_EQ_INT(chown(path, uid, gid), 0);
		(void)stat(path, &info);
		ASSERT_EQ_INT((int)info.st_uid, (int)uid);
		ASSERT_EQ_INT(sessd_spool_replay(&spool, order_dispatch, &fake, &stats), 0);
		ASSERT_EQ_INT((int)count_json_files(directory), 1); /* kept, not dispatched */
	}

	remove_directory(directory);
	free(directory);
	return 0;
}

static int
test_spool_init_failure_is_safe(void)
{
	char                         *directory = make_directory();
	char                          spool_file[SESSD_MAX_PATH_LEN];
	struct sessd_pam_config       config;
	struct sessd_pam_identity     identity;
	struct sessd_pam_session_data data;

	ASSERT_TRUE(directory != NULL);
	join_path(spool_file, sizeof(spool_file), directory, "spool-file");
	ASSERT_TRUE(spool_file[0] != '\0');
	ASSERT_EQ_INT(write_raw_file(directory, "spool-file", "x"), 0);
	config = (struct sessd_pam_config){
		.socket_path = "/tmp/not-used",
		.spool_dir = spool_file,
		.timeout_ms = 100,
	};
	fake_reset();
	make_identity(&identity);

	/* The spool cannot be initialized. The Varlink call must still run and the
	 * stale handle must never be passed to sessd_spool_remove(). */
	ASSERT_EQ_INT(sessd_pam_session_open(&config, &identity, &fake_ops, &fake, &data), 0);
	ASSERT_TRUE(fake.login_calls == 1);
	ASSERT_EQ_INT(sessd_pam_session_close(&config, &data, &identity, &fake_ops, &fake), 0);
	ASSERT_TRUE(fake.logout_calls == 1);

	remove_directory(directory);
	free(directory);
	return 0;
}

static int
test_spool_event_id_validation(void)
{
	char                    *directory = make_directory();
	char                     json[SESSD_MAX_PATH_LEN];
	char                     event_id[SESSD_UUID_STR_LEN];
	struct sessd_spool       spool;
	struct sessd_spool       empty = { 0 };
	struct sessd_spool_event event = { 0 };

	ASSERT_TRUE(directory != NULL);
	ASSERT_EQ_INT(sessd_spool_init(&spool, directory), 0);
	event.version = SESSD_SPOOL_EVENT_VERSION;
	event.kind = SESSD_SPOOL_LOGIN_CONFIRMED;
	copy_text_value(event.user, sizeof(event.user), "alice");

	copy_text_value(event.event_id, sizeof(event.event_id), "../escape");
	ASSERT_EQ_INT(sessd_spool_write(&spool, &event), -EINVAL);
	ASSERT_EQ_INT(sessd_spool_remove(&spool, "../escape"), -EINVAL);
	ASSERT_EQ_INT(sessd_spool_remove(&spool, ""), -EINVAL);
	ASSERT_EQ_INT(sessd_spool_remove(&empty, "01900000-0000-7000-8000-000000000001"), -EINVAL);

	ASSERT_EQ_INT(sessd_uuid_v7(event_id), 0);
	copy_text_value(event.event_id, sizeof(event.event_id), event_id);
	ASSERT_EQ_INT(sessd_spool_write(&empty, &event), -EINVAL);
	ASSERT_EQ_INT(sessd_spool_write(&spool, &event), 0);
	ASSERT_EQ_INT(sessd_spool_remove(&spool, event_id), 0);

	copy_text_value(json, sizeof(json),
	                "{\"version\":1,\"kind\":\"login_confirmed\",\"event_id\":\"../escape\","
	                "\"user\":\"alice\"}");
	ASSERT_EQ_INT(sessd_spool_parse_event(json, &event), -EINVAL);

	remove_directory(directory);
	free(directory);
	return 0;
}

static int
test_identity_control_chars_are_sanitized(void)
{
	char                   *directory = make_directory();
	struct sessd_pam_config config = {
		.socket_path = "/tmp/not-used",
		.spool_dir = directory,
		.timeout_ms = 100,
	};
	struct sessd_pam_identity     identity;
	struct sessd_pam_session_data data;
	json_t                       *object;
	const char                   *tty;
	const char                   *host;
	const char                   *service;

	ASSERT_TRUE(directory != NULL);
	fake_reset();
	make_identity(&identity);
	identity.tty = "pts/0\x1b[31m";
	identity.host = "evil\r\nhost";
	identity.service = "ss\thd";
	identity.source_ip = "";
	fake.login_rc = -ECONNREFUSED;

	ASSERT_EQ_INT(sessd_pam_session_open(&config, &identity, &fake_ops, &fake, &data), 0);
	ASSERT_EQ_INT((int)count_json_files(directory), 1);
	object = load_single_spool_json(directory);
	ASSERT_TRUE(object != NULL);
	tty = json_string_value(json_object_get(object, "tty"));
	host = json_string_value(json_object_get(object, "host"));
	service = json_string_value(json_object_get(object, "service"));
	ASSERT_TRUE(tty != NULL && strcmp(tty, "pts/0?[31m") == 0);
	ASSERT_TRUE(host != NULL && strcmp(host, "evil??host") == 0);
	ASSERT_TRUE(service != NULL && strcmp(service, "ss?hd") == 0);
	json_decref(object);

	remove_directory(directory);
	free(directory);
	return 0;
}

static int
test_null_transport_response_keeps_spool(void)
{
	char                   *directory = make_directory();
	struct sessd_pam_config config = {
		.socket_path = "/tmp/not-used",
		.spool_dir = directory,
		.timeout_ms = 100,
	};
	struct sessd_pam_identity     identity;
	struct sessd_pam_session_data data;

	ASSERT_TRUE(directory != NULL);
	fake_reset();
	make_identity(&identity);

	fake.login_null_response = true;
	ASSERT_EQ_INT(sessd_pam_session_open(&config, &identity, &fake_ops, &fake, &data), 0);
	ASSERT_EQ_INT((int)count_json_files(directory), 1);

	fake_reset();
	fake.logout_null_response = true;
	ASSERT_EQ_INT(sessd_pam_session_close(&config, &data, &identity, &fake_ops, &fake), 0);
	/* Replay consumed the login (success), then the null logout stayed: a NULL
	 * response is a transport failure, so the file must not be dropped. */
	ASSERT_EQ_INT((int)count_json_files(directory), 1);

	fake_reset();
	fake.failed_null_response = true;
	ASSERT_EQ_INT(sessd_pam_record_failure(&config, &identity, &fake_ops, &fake), 0);
	ASSERT_EQ_INT((int)count_json_files(directory), 2);

	remove_directory(directory);
	free(directory);
	return 0;
}

static int
test_null_spool_config(void)
{
	struct sessd_pam_config config = {
		.socket_path = "/tmp/not-used",
		.spool_dir = NULL,
		.timeout_ms = 100,
	};
	struct sessd_pam_identity     identity = { 0 };
	struct sessd_pam_session_data data;

	identity.user = "alice";
	ASSERT_EQ_INT(sessd_pam_session_open(&config, &identity, &fake_ops, &fake, &data), -EINVAL);
	ASSERT_EQ_INT(sessd_pam_session_close(&config, &data, &identity, &fake_ops, &fake),
	              -EINVAL);
	ASSERT_EQ_INT(sessd_pam_record_failure(&config, &identity, &fake_ops, &fake), -EINVAL);
	ASSERT_EQ_INT(sessd_pam_replay(&config, &fake_ops, &fake), -EINVAL);
	return 0;
}

static void
child_exit(json_t *parameters, int status)
{
	json_decref(parameters);
	_exit(status);
}

static int
test_varlink_client_errors(void)
{
	char    template[] = "/tmp/sessd-varlink-error-XXXXXX";
	char   *directory = mkdtemp(template);
	char    path[SESSD_MAX_PATH_LEN];
	json_t *response = NULL;
	json_t *parameters = json_object();
	int     listener;
	pid_t   child;
	int     rc;

	ASSERT_TRUE(directory != NULL);
	ASSERT_EQ_INT(sessd_varlink_client_call(NULL, 100, "x", parameters, &response), -EINVAL);
	ASSERT_EQ_INT(sessd_varlink_client_call("", 100, "x", parameters, &response), -EINVAL);
	join_path(path, sizeof(path), directory, "missing");
	rc = sessd_varlink_client_call(path, 100, "x", parameters, &response);
	ASSERT_TRUE(rc < 0);

	join_path(path, sizeof(path), directory, "io.sessd");
	listener = make_server(path);
	child = fork();
	ASSERT_TRUE(child >= 0);
	if (child == 0) {
		int               client = accept(listener, NULL, NULL);
		static const char garbage[] = "garbage";

		(void)close(listener);
		if (client < 0) {
			child_exit(parameters, 1);
		}
		ssize_t ignored = write(client, garbage, sizeof(garbage) - 1U);

		(void)ignored;
		(void)close(client);
		child_exit(parameters, 0);
	}
	(void)close(listener);
	/* The helper child must accept and close before this deadline: 200 ms was
	 * too short on a loaded Alpine runner and produced EAGAIN instead of the
	 * reset we want. This is the error-path test, not the timeout test. */
	rc = sessd_varlink_client_call(path, 2000, "x", parameters, &response);
	ASSERT_TRUE(rc == -ECONNRESET || rc == -EPIPE || rc == -ECONNABORTED);
	ASSERT_TRUE(waitpid(child, NULL, 0) == child);
	(void)unlink(path);

	join_path(path, sizeof(path), directory, "io.sessd");
	listener = make_server(path);
	child = fork();
	ASSERT_TRUE(child >= 0);
	if (child == 0) {
		int  client = accept(listener, NULL, NULL);
		char block[4096];

		(void)close(listener);
		if (client < 0) {
			child_exit(parameters, 1);
		}
		for (size_t index = 0; index < sizeof(block); ++index) {
			block[index] = 'a';
		}
		for (int index = 0; index < 20; ++index) {
			if (write(client, block, sizeof(block)) <= 0) {
				break;
			}
		}
		(void)close(client);
		child_exit(parameters, 0);
	}
	(void)close(listener);
	rc = sessd_varlink_client_call(path, 1000, "x", parameters, &response);
	ASSERT_TRUE(rc == -EMSGSIZE || rc == -ECONNRESET || rc == -EPIPE || rc == -ECONNABORTED ||
	            rc == -EPROTO || rc == -ETIMEDOUT || rc == -EAGAIN || rc == -EWOULDBLOCK);
	(void)kill(child, SIGKILL);
	ASSERT_TRUE(waitpid(child, NULL, 0) == child);
	(void)unlink(path);

	ASSERT_EQ_INT(sessd_varlink_client_call("x", 100, NULL, parameters, &response), -EINVAL);
	join_path(path, sizeof(path), directory, "io.sessd");
	listener = make_server(path);
	child = fork();
	ASSERT_TRUE(child >= 0);
	if (child == 0) {
		int               client = accept(listener, NULL, NULL);
		static const char reply[] = "garbage";

		(void)close(listener);
		if (client < 0) {
			child_exit(parameters, 1);
		}
		{
			ssize_t written = write(client, reply, sizeof(reply));

			(void)written;
		}
		(void)close(client);
		child_exit(parameters, 0);
	}
	(void)close(listener);
	rc = sessd_varlink_client_call(path, 100, "x", NULL, &response);
	ASSERT_TRUE(rc < 0);
	ASSERT_TRUE(waitpid(child, NULL, 0) == child);
	(void)unlink(path);

	{
		json_t *huge = json_object();
		char   *value = malloc(70000U);
		json_t *big_parameters = json_object();

		ASSERT_TRUE(value != NULL);
		ASSERT_TRUE(huge != NULL);
		ASSERT_TRUE(big_parameters != NULL);
		for (size_t index = 0; index < 69999U; ++index) {
			value[index] = 'a';
		}
		value[69999U] = '\0';
		(void)json_object_set_new(big_parameters, "blob", json_string(value));
		(void)json_object_set_new(huge, "method", json_string("x"));
		(void)json_object_set(huge, "parameters", big_parameters);
		rc = sessd_varlink_client_call("/tmp/not-used", 100, "x", big_parameters,
		                               &response);
		ASSERT_EQ_INT(rc, -EMSGSIZE);
		json_decref(huge);
		json_decref(big_parameters);
		free(value);
	}
	json_decref(parameters);
	(void)rmdir(directory);
	return 0;
}

static int
fill_backlog(const char *path)
{
	struct sockaddr_un address = { 0 };
	int                fd = socket(AF_UNIX, SOCK_STREAM, 0);

	if (fd < 0) {
		return -1;
	}
	address.sun_family = AF_UNIX;
	copy_text_value(address.sun_path, sizeof(address.sun_path), path);
	if (connect(fd, (const struct sockaddr *)&address, sizeof(address)) != 0) {
		(void)close(fd);
		return -1;
	}
	return fd;
}

static pid_t
start_direct_server(int listener, const char *reply, bool close_immediately)
{
	pid_t child = fork();

	if (child == 0) {
		int     client = accept(listener, NULL, NULL);
		char    buffer[1024];
		ssize_t count;

		(void)close(listener);
		if (client < 0) {
			_exit(1);
		}
		if (close_immediately) {
			(void)close(client);
			_exit(0);
		}
		count = read(client, buffer, sizeof(buffer) - 1U);
		(void)count;
		if (reply != NULL) {
			server_write(client, reply);
		}
		(void)close(client);
		_exit(0);
	}
	return child;
}

static pid_t
start_accept_client(int listener, const char *reply, bool close_first, json_t *inherited)
{
	pid_t child = fork();

	if (child == 0) {
		int filler;

		json_decref(inherited);
		filler = accept(listener, NULL, NULL);
		if (filler < 0) {
			_exit(1);
		}
		(void)close(filler);
		if (close_first) {
			(void)close(listener);
			_exit(0);
		}
		{
			int     client = accept(listener, NULL, NULL);
			char    buffer[1024];
			ssize_t count;

			if (client < 0) {
				_exit(1);
			}
			count = read(client, buffer, sizeof(buffer) - 1U);
			(void)count;
			if (reply != NULL) {
				server_write(client, reply);
			}
			(void)close(client);
		}
		(void)close(listener);
		_exit(0);
	}
	return child;
}

static int
test_varlink_client_einprogress(void)
{
	char    template[] = "/tmp/sessd-varlink-einprogress-XXXXXX";
	char   *directory = mkdtemp(template);
	char    path[SESSD_MAX_PATH_LEN];
	json_t *response = NULL;
	json_t *parameters = json_object();
	int     listener;
	int     filler;
	pid_t   child;
	int     rc;

	ASSERT_TRUE(directory != NULL);
	join_path(path, sizeof(path), directory, "io.sessd");
	listener = make_server_depth(path, 1);
	child = start_accept_client(listener, "{\"parameters\":{\"ok\":true}}", false, parameters);
	filler = fill_backlog(path);
	ASSERT_TRUE(filler >= 0);
	rc = sessd_varlink_client_call(path, 1000, "x", parameters, &response);
	ASSERT_EQ_INT(rc, 0);
	json_decref(response);
	(void)close(filler);
	wait_server(child);
	(void)unlink(path);

	/* With a full backlog and no accept, the connect deadline expires. */
	listener = make_server_depth(path, 1);
	child = start_accept_client(listener, NULL, true, parameters);
	filler = fill_backlog(path);
	ASSERT_TRUE(filler >= 0);
	rc = sessd_varlink_client_call(path, 100, "x", parameters, &response);
	ASSERT_EQ_INT(rc, -ETIMEDOUT);
	(void)close(filler);
	(void)kill(child, SIGKILL);
	(void)waitpid(child, NULL, 0);
	(void)unlink(path);

	json_decref(parameters);
	(void)rmdir(directory);
	return 0;
}

static int
test_varlink_client_connect_error(void)
{
	char    template[] = "/tmp/sessd-varlink-connect-error-XXXXXX";
	char   *directory = mkdtemp(template);
	char    path[SESSD_MAX_PATH_LEN];
	json_t *response = NULL;
	json_t *parameters = json_object();
	int     listener;
	int     filler;
	pid_t   child;
	int     rc;

	ASSERT_TRUE(directory != NULL);
	join_path(path, sizeof(path), directory, "io.sessd");
	listener = make_server(path);
	child = fork();
	ASSERT_TRUE(child >= 0);
	if (child == 0) {
		int accepted = accept(listener, NULL, NULL);

		json_decref(parameters);
		if (accepted >= 0) {
			(void)close(accepted);
		}
		{
			struct timespec delay = { 0, 100000000L };

			while (nanosleep(&delay, &delay) != 0 && errno == EINTR) {
			}
		}
		(void)close(listener);
		_exit(0);
	}
	filler = fill_backlog(path);
	ASSERT_TRUE(filler >= 0);
	rc = sessd_varlink_client_call(path, 1000, "x", parameters, &response);
	ASSERT_TRUE(rc == -ECONNREFUSED || rc == -ECONNRESET || rc == -ETIMEDOUT);
	(void)close(filler);
	wait_server(child);
	(void)unlink(path);
	json_decref(parameters);
	(void)rmdir(directory);
	return 0;
}

static int
test_varlink_client_frames(void)
{
	char    template[] = "/tmp/sessd-varlink-frames-XXXXXX";
	char   *directory = mkdtemp(template);
	char    path[SESSD_MAX_PATH_LEN];
	json_t *response = NULL;
	int     listener;
	pid_t   child;
	int     rc;

	ASSERT_TRUE(directory != NULL);
	join_path(path, sizeof(path), directory, "io.sessd");

	/* Immediate EOF after accept. */
	listener = make_server(path);
	child = start_direct_server(listener, NULL, true);
	rc = sessd_varlink_client_call(path, 200, "x", NULL, &response);
	ASSERT_TRUE(rc == -ECONNRESET || rc == -EPIPE);
	wait_server(child);
	(void)unlink(path);

	/* A complete NUL frame with invalid JSON. */
	listener = make_server(path);
	child = start_direct_server(listener, "garbage", false);
	rc = sessd_varlink_client_call(path, 200, "x", NULL, &response);
	ASSERT_TRUE(rc < 0);
	wait_server(child);
	(void)unlink(path);

	/* NULL parameters and timeout 0 select the default deadline. */
	listener = make_server(path);
	child = start_direct_server(listener, "{\"parameters\":{\"ok\":true}}", false);
	rc = sessd_varlink_client_call(path, 0, "x", NULL, &response);
	ASSERT_EQ_INT(rc, 0);
	json_decref(response);
	wait_server(child);
	(void)unlink(path);

	/* A response frame that exactly fills max_response including its NUL. */
	{
		static const char prefix[] = "{\"parameters\":{\"pad\":\"";
		static const char suffix[] = "\"}}";
		const size_t      total = SESSD_MAX_MESSAGE_SIZE - 1U;
		const size_t      prefix_length = sizeof(prefix) - 1U;
		const size_t      suffix_length = sizeof(suffix) - 1U;
		char             *reply = malloc(total + 1U);

		ASSERT_TRUE(reply != NULL);
		for (size_t index = 0; index < prefix_length; ++index) {
			reply[index] = prefix[index];
		}
		for (size_t index = 0; index < total - prefix_length - suffix_length; ++index) {
			reply[prefix_length + index] = 'a';
		}
		for (size_t index = 0; index < suffix_length; ++index) {
			reply[total - suffix_length + index] = suffix[index];
		}
		reply[total] = '\0';
		listener = make_server(path);
		child = start_direct_server(listener, reply, false);
		rc = sessd_varlink_client_call(path, 1000, "x", NULL, &response);
		ASSERT_EQ_INT(rc, 0);
		ASSERT_TRUE(response != NULL);
		json_decref(response);
		free(reply);
		wait_server(child);
		(void)unlink(path);
	}

	(void)rmdir(directory);
	return 0;
}

static void
noop_signal(int signo)
{
	(void)signo;
}

static pid_t
start_delayed_server(int listener, long delay_ns, const char *reply)
{
	pid_t child = fork();

	if (child == 0) {
		int     client = accept(listener, NULL, NULL);
		char    buffer[1024];
		ssize_t count;

		(void)close(listener);
		if (client < 0) {
			_exit(1);
		}
		count = read(client, buffer, sizeof(buffer) - 1U);
		(void)count;
		{
			struct timespec delay = { 0, delay_ns };

			while (nanosleep(&delay, &delay) != 0 && errno == EINTR) {
			}
		}
		server_write(client, reply);
		(void)close(client);
		_exit(0);
	}
	return child;
}

static int
test_varlink_client_eintr(void)
{
	char             template[] = "/tmp/sessd-varlink-eintr-XXXXXX";
	char            *directory = mkdtemp(template);
	char             path[SESSD_MAX_PATH_LEN];
	struct sigaction action = { 0 };
	struct itimerval timer = { 0 };
	json_t          *response = NULL;
	int              listener;
	pid_t            child;
	int              rc;

	ASSERT_TRUE(directory != NULL);
	join_path(path, sizeof(path), directory, "io.sessd");
	listener = make_server(path);
	child = start_delayed_server(listener, 200000000L, "{\"parameters\":{\"ok\":true}}");
	action.sa_handler = noop_signal;
	ASSERT_EQ_INT(sigemptyset(&action.sa_mask), 0);
	ASSERT_EQ_INT(sigaction(SIGALRM, &action, NULL), 0);
	timer.it_value.tv_usec = 50000;
	ASSERT_EQ_INT(setitimer(ITIMER_REAL, &timer, NULL), 0);
	rc = sessd_varlink_client_call(path, 1000, "x", NULL, &response);
	ASSERT_EQ_INT(rc, 0);
	json_decref(response);
	timer = (struct itimerval){ 0 };
	(void)setitimer(ITIMER_REAL, &timer, NULL);
	(void)signal(SIGALRM, SIG_DFL);
	wait_server(child);
	(void)unlink(path);
	(void)rmdir(directory);
	return 0;
}

static int
test_varlink_client_backpressure(void)
{
	char    template[] = "/tmp/sessd-varlink-backpressure-XXXXXX";
	char   *directory = mkdtemp(template);
	char    path[SESSD_MAX_PATH_LEN];
	json_t *parameters = json_object();
	json_t *response = NULL;
	char   *value = malloc(60000U);
	int     listener;
	int     receive_buffer = 1024;
	pid_t   child;
	int     rc;

	ASSERT_TRUE(directory != NULL);
	ASSERT_TRUE(value != NULL);
	for (size_t index = 0; index < 59999U; ++index) {
		value[index] = 'a';
	}
	value[59999U] = '\0';
	ASSERT_EQ_INT(json_object_set_new(parameters, "blob", json_string(value)), 0);
	free(value);
	join_path(path, sizeof(path), directory, "io.sessd");
	listener = make_server(path);
	ASSERT_EQ_INT(setsockopt(listener, SOL_SOCKET, SO_RCVBUF, &receive_buffer,
	                         sizeof(receive_buffer)),
	              0);
	child = fork();
	ASSERT_TRUE(child >= 0);
	if (child == 0) {
		int             client = accept(listener, NULL, NULL);
		struct timespec delay = { 0, 300000000L };

		json_decref(parameters);
		(void)close(listener);
		if (client >= 0) {
			while (nanosleep(&delay, &delay) != 0 && errno == EINTR) {
			}
			(void)close(client);
		}
		_exit(0);
	}
	rc = sessd_varlink_client_call(path, 100, "x", parameters, &response);
	ASSERT_TRUE(rc == -ETIMEDOUT || rc == -EPIPE || rc == -ECONNRESET);
	wait_server(child);
	(void)unlink(path);
	json_decref(parameters);
	(void)rmdir(directory);
	return 0;
}

static int
test_guards(void)
{
	struct sessd_pam_config       config = { 0 };
	struct sessd_pam_identity     identity = { 0 };
	struct sessd_pam_session_data data;

	ASSERT_EQ_INT(sessd_pam_session_open(NULL, NULL, NULL, NULL, NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_pam_session_open(&config, &identity, &fake_ops, &fake, &data), -EINVAL);
	ASSERT_EQ_INT(sessd_pam_session_close(NULL, NULL, NULL, NULL, NULL), -EINVAL);
	ASSERT_EQ_INT(sessd_pam_replay(NULL, NULL, NULL), -EINVAL);
	return 0;
}

static int
test_varlink_client_timeout_500(void)
{
	char    template[] = "/tmp/sessd-varlink-timeout500-XXXXXX";
	char   *directory = mkdtemp(template);
	char    path[SESSD_MAX_PATH_LEN];
	json_t *response = NULL;
	int     listener;
	pid_t   child;
	int     rc;

	ASSERT_TRUE(directory != NULL);
	join_path(path, sizeof(path), directory, "io.sessd");
	listener = make_server(path);
	child = start_delayed_server(listener, 600000000L, "{\"parameters\":{}}");
	rc = sessd_varlink_client_call(path, 500, "test.Method", NULL, &response);
	ASSERT_EQ_INT(rc, -ETIMEDOUT);
	ASSERT_TRUE(response == NULL);
	wait_server(child);
	(void)unlink(path);
	(void)rmdir(directory);
	return 0;
}

static int
test_pam_truncates_oversized_optional_identity(void)
{
	char                   *directory = make_directory();
	struct sessd_pam_config config = {
		.socket_path = "/tmp/sessd-not-used",
		.spool_dir = directory,
		.timeout_ms = 50,
	};
	char                          tty[301];
	char                          host[301];
	char                          user[301];
	struct sessd_pam_identity     identity = { 0 };
	struct sessd_pam_session_data data;
	json_t                       *object;
	const char                   *stored_tty;
	const char                   *stored_host;

	ASSERT_TRUE(directory != NULL);
	memset(tty, 'a', sizeof(tty) - 1U);
	tty[sizeof(tty) - 1U] = '\0';
	memset(host, 'b', sizeof(host) - 1U);
	host[sizeof(host) - 1U] = '\0';
	memset(user, 'u', sizeof(user) - 1U);
	user[sizeof(user) - 1U] = '\0';

	/* A required user that does not fit is still rejected. */
	identity.user = user;
	identity.tty = "pts/0";
	identity.host = "host";
	identity.service = "sshd";
	ASSERT_EQ_INT(sessd_pam_session_open(&config, &identity, &fake_ops, &fake, &data), -EINVAL);

	/* Optional PAM_TTY/PAM_RHOST are truncated, not dropped. */
	fake_reset();
	fake.login_rc = -ECONNREFUSED;
	make_identity(&identity);
	identity.tty = tty;
	identity.host = host;
	ASSERT_EQ_INT(sessd_pam_session_open(&config, &identity, &fake_ops, &fake, &data), 0);
	ASSERT_EQ_INT((int)count_json_files(directory), 1);
	object = load_single_spool_json(directory);
	ASSERT_TRUE(object != NULL);
	stored_tty = json_string_value(json_object_get(object, "tty"));
	stored_host = json_string_value(json_object_get(object, "host"));
	ASSERT_TRUE(stored_tty != NULL);
	ASSERT_TRUE(stored_host != NULL);
	ASSERT_EQ_INT((int)strlen(stored_tty), (int)SESSD_MAX_TTY_LEN - 1);
	ASSERT_EQ_INT((int)strlen(stored_host), (int)SESSD_MAX_HOST_LEN - 1);
	json_decref(object);

	remove_directory(directory);
	free(directory);
	return 0;
}

static int
test_record_failure(void)
{
	char                   *directory = make_directory();
	struct sessd_pam_config config = {
		.socket_path = "/tmp/not-used",
		.spool_dir = directory,
		.timeout_ms = 100,
	};
	struct sessd_pam_identity identity;

	ASSERT_TRUE(directory != NULL);
	fake_reset();
	make_identity(&identity);
	ASSERT_EQ_INT(sessd_pam_record_failure(&config, &identity, &fake_ops, &fake), 0);
	ASSERT_EQ_INT(fake.failed_calls, 1);
	ASSERT_EQ_INT((int)count_json_files(directory), 0);

	fake_reset();
	fake.failed_rc = -ECONNREFUSED;
	ASSERT_EQ_INT(sessd_pam_record_failure(&config, &identity, &fake_ops, &fake), 0);
	ASSERT_EQ_INT((int)count_json_files(directory), 1);

	fake_reset();
	fake.failed_error = "io.sessd.Error.DatabaseUnavailable";
	ASSERT_EQ_INT(sessd_pam_record_failure(&config, &identity, &fake_ops, &fake), 0);
	ASSERT_EQ_INT((int)count_json_files(directory), 2);

	fake_reset();
	fake.failed_error = "io.sessd.Error.InvalidArgument";
	ASSERT_EQ_INT(sessd_pam_record_failure(&config, &identity, &fake_ops, &fake), 0);
	ASSERT_EQ_INT((int)count_json_files(directory), 2);

	fake_reset();
	fake.failed_rc = -ECONNREFUSED;
	ASSERT_EQ_INT(sessd_pam_record_failure(&config, &identity, &fake_ops, &fake), 0);
	ASSERT_EQ_INT((int)count_json_files(directory), 3);
	fake.failed_rc = 0;
	ASSERT_EQ_INT(sessd_pam_replay(&config, &fake_ops, &fake), 0);
	ASSERT_TRUE(fake.failed_calls >= 3);
	ASSERT_EQ_INT((int)count_json_files(directory), 0);

	remove_directory(directory);
	free(directory);
	return 0;
}

static bool
cgroup_matches(const char *input, const char *expected)
{
	char out[SESSD_MAX_CONTAINER_LEN];

	if (sessd_pam_parse_cgroup(input, out, sizeof(out)) != 0) {
		return false;
	}
	return strcmp(out, expected) == 0;
}

static bool
mountinfo_matches(const char *input, const char *expected)
{
	char out[SESSD_MAX_CONTAINER_LEN];

	if (sessd_pam_parse_mountinfo(input, out, sizeof(out)) != 0) {
		return false;
	}
	return strcmp(out, expected) == 0;
}

static int
test_parse_cgroup(void)
{
	ASSERT_TRUE(cgroup_matches("0::/\n", ""));
	ASSERT_TRUE(cgroup_matches("0::/user.slice/user-1000.slice/user@1000.service/app.slice/"
	                           "app-example.sessd-utility.desktop-40684.scope\n",
	                           ""));
	ASSERT_TRUE(cgroup_matches("1:name=systemd:/\n", ""));
	ASSERT_TRUE(cgroup_matches("12:pids:/\n1:name=systemd:/\n", ""));

	ASSERT_TRUE(cgroup_matches("0::/system.slice/docker-" CONTAINER_HEX_A ".scope\n",
	                           CONTAINER_HEX_A));
	ASSERT_TRUE(cgroup_matches("0::/user.slice/user-1000.slice/user@1000.service/user.slice/"
	                           "libpod-" CONTAINER_HEX_A ".scope\n",
	                           CONTAINER_HEX_A));
	ASSERT_TRUE(
		cgroup_matches("1:name=systemd:/docker/" CONTAINER_HEX_A "\n", CONTAINER_HEX_A));
	ASSERT_TRUE(cgroup_matches("1:name=systemd:/docker/" CONTAINER_HEX_A "/payload\n",
	                           CONTAINER_HEX_A));
	ASSERT_TRUE(cgroup_matches("0::/lxc.payload.my-container\n", "my-container"));
	ASSERT_TRUE(cgroup_matches("1:name=systemd:/lxc/my-container\n", "my-container"));
	ASSERT_TRUE(cgroup_matches("0::/machine.slice/machine-nspawn-test.scope\n", "nspawn-test"));
	ASSERT_TRUE(cgroup_matches("0::/system.slice/crio-" CONTAINER_HEX_A ".scope\n",
	                           CONTAINER_HEX_A));
	ASSERT_TRUE(cgroup_matches(
		"0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1.slice/"
		"cri-containerd-" CONTAINER_HEX_A ".scope\n",
		CONTAINER_HEX_A));
	ASSERT_TRUE(cgroup_matches("0::/kubepods/pod1/" CONTAINER_HEX_A "\n", CONTAINER_HEX_A));

	ASSERT_TRUE(cgroup_matches("0::/system.slice/docker-" CONTAINER_HEX_A
	                           ".scope/docker-" CONTAINER_HEX_B ".scope\n",
	                           CONTAINER_HEX_B));
	ASSERT_TRUE(cgroup_matches("0::/\n1:name=systemd:/docker/" CONTAINER_HEX_A "\n",
	                           CONTAINER_HEX_A));
	ASSERT_TRUE(cgroup_matches("garbage\n0::/\n", ""));
	ASSERT_TRUE(cgroup_matches("0::/docker/not-a-full-id\n", ""));
	ASSERT_TRUE(cgroup_matches("0::/lxc/not-a-full-id\n", "not-a-full-id"));
	return 0;
}

static int
test_cgroup_output_bounds(void)
{
	char out[8];

	/* A candidate that does not fit is ignored, never truncated into a bogus
	 * container id. */
	ASSERT_EQ_INT(sessd_pam_parse_cgroup("0::/lxc.payload.abcdefgh", out, sizeof(out)), 0);
	ASSERT_TRUE(out[0] == '\0');
	ASSERT_EQ_INT(sessd_pam_parse_cgroup("0::/lxc.payload.abc", out, sizeof(out)), 0);
	ASSERT_TRUE(strcmp(out, "abc") == 0);

	ASSERT_EQ_INT(sessd_pam_parse_cgroup("", out, sizeof(out)), 0);
	ASSERT_TRUE(out[0] == '\0');
	ASSERT_EQ_INT(sessd_pam_parse_cgroup("0::/docker-not-hex", out, sizeof(out)), 0);
	ASSERT_TRUE(out[0] == '\0');

	ASSERT_EQ_INT(sessd_pam_parse_mountinfo("no tokens here", out, sizeof(out)), 0);
	ASSERT_TRUE(out[0] == '\0');
	return 0;
}

static int
test_parse_mountinfo(void)
{
	ASSERT_TRUE(mountinfo_matches("45 43 0:29 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime "
	                              "- cgroup2 cgroup2 rw\n",
	                              ""));
	ASSERT_TRUE(mountinfo_matches("45 43 0:29 /system.slice/docker-" CONTAINER_HEX_A
	                              ".scope /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n",
	                              CONTAINER_HEX_A));
	ASSERT_TRUE(mountinfo_matches("678 655 254:1 /var/lib/docker/containers/" CONTAINER_HEX_A
	                              "/hostname /etc/hostname rw,relatime - ext4 /dev/vda1 rw\n",
	                              CONTAINER_HEX_A));
	ASSERT_TRUE(mountinfo_matches(
		"678 655 254:1 /home/user/.local/share/docker/containers/" CONTAINER_HEX_A
		"/resolv.conf /etc/resolv.conf rw shared:1 - ext4 /dev/vda1 rw\n",
		CONTAINER_HEX_A));
	ASSERT_TRUE(mountinfo_matches(
		"678 655 254:1 /var/lib/containers/storage/overlay-containers/" CONTAINER_HEX_A
		"/userdata/hostname /etc/hostname rw - ext4 /dev/vda1 rw\n",
		CONTAINER_HEX_A));
	ASSERT_TRUE(mountinfo_matches(
		"841 893 0:49 /containers/overlay-containers/" CONTAINER_HEX_A
		"/userdata/hosts /etc/hosts rw,nosuid,nodev,relatime - tmpfs tmpfs rw,seclabel\n",
		CONTAINER_HEX_A));
	ASSERT_TRUE(mountinfo_matches(
		"678 655 254:1 /var/lib/containers/storage/overlay-containers/" CONTAINER_HEX_A
		"/userdata/containerenv /run/.containerenv rw - tmpfs tmpfs rw\n",
		CONTAINER_HEX_A));
	ASSERT_TRUE(mountinfo_matches("678 655 254:1 /var/lib/docker/containers/" CONTAINER_HEX_A
	                              "/hostname /mnt/data rw - ext4 /dev/vda1 rw\n",
	                              ""));
	ASSERT_TRUE(mountinfo_matches("678 655 254:1 /var/lib/docker/containers/not-an-id/hostname "
	                              "/etc/hostname rw - ext4 "
	                              "/dev/vda1 rw\n",
	                              ""));
	ASSERT_TRUE(mountinfo_matches(
		"678 655 254:1 "
		"/var/lib/containerd/io.containerd.grpc.v1.cri/sandboxes/" CONTAINER_HEX_A
		"/hostname /etc/hostname rw - ext4 /dev/vda1 rw\n",
		""));
	ASSERT_TRUE(mountinfo_matches("", ""));
	return 0;
}

static int
test_resolve_container_files(void)
{
	char *directory = make_directory();
	char  cgroup_path[SESSD_MAX_PATH_LEN];
	char  mountinfo_path[SESSD_MAX_PATH_LEN];
	char  missing_cgroup[SESSD_MAX_PATH_LEN];
	char  missing_mountinfo[SESSD_MAX_PATH_LEN];
	char  out[SESSD_MAX_CONTAINER_LEN];

	ASSERT_TRUE(directory != NULL);
	join_path(cgroup_path, sizeof(cgroup_path), directory, "cgroup");
	join_path(mountinfo_path, sizeof(mountinfo_path), directory, "mountinfo");
	join_path(missing_cgroup, sizeof(missing_cgroup), directory, "cgroup-missing");
	join_path(missing_mountinfo, sizeof(missing_mountinfo), directory, "mountinfo-missing");

	ASSERT_EQ_INT(write_raw_file(directory, "cgroup",
	                             "0::/system.slice/docker-" CONTAINER_HEX_A ".scope\n"),
	              0);
	ASSERT_EQ_INT(write_raw_file(directory, "mountinfo",
	                             "45 43 0:29 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n"),
	              0);
	ASSERT_EQ_INT(sessd_pam_resolve_container(cgroup_path, mountinfo_path, out, sizeof(out)),
	              0);
	ASSERT_TRUE(strcmp(out, CONTAINER_HEX_A) == 0);

	ASSERT_EQ_INT(write_raw_file(directory, "cgroup", "0::/\n"), 0);
	ASSERT_EQ_INT(write_raw_file(directory, "mountinfo",
	                             "678 655 254:1 /var/lib/docker/containers/" CONTAINER_HEX_A
	                             "/hostname /etc/hostname rw - ext4 /dev/vda1 rw\n"),
	              0);
	ASSERT_EQ_INT(sessd_pam_resolve_container(cgroup_path, mountinfo_path, out, sizeof(out)),
	              0);
	ASSERT_TRUE(strcmp(out, CONTAINER_HEX_A) == 0);

	ASSERT_EQ_INT(write_raw_file(directory, "cgroup", "0::/\n"), 0);
	ASSERT_EQ_INT(write_raw_file(directory, "mountinfo",
	                             "45 43 0:29 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n"),
	              0);
	ASSERT_EQ_INT(sessd_pam_resolve_container(cgroup_path, mountinfo_path, out, sizeof(out)),
	              0);
	ASSERT_TRUE(out[0] == '\0');

	ASSERT_EQ_INT(
		sessd_pam_resolve_container(missing_cgroup, missing_mountinfo, out, sizeof(out)),
		-ENOENT);
	ASSERT_TRUE(out[0] == '\0');

	ASSERT_EQ_INT(sessd_pam_resolve_container(missing_cgroup, mountinfo_path, out, sizeof(out)),
	              -ENOENT);
	ASSERT_TRUE(out[0] == '\0');

	ASSERT_EQ_INT(write_raw_file(directory, "mountinfo",
	                             "678 655 254:1 /var/lib/docker/containers/" CONTAINER_HEX_A
	                             "/hostname /etc/hostname rw - ext4 /dev/vda1 rw\n"),
	              0);
	ASSERT_EQ_INT(sessd_pam_resolve_container(missing_cgroup, mountinfo_path, out, sizeof(out)),
	              0);
	ASSERT_TRUE(strcmp(out, CONTAINER_HEX_A) == 0);

	remove_directory(directory);
	free(directory);
	return 0;
}

static int
test_identity_container(void)
{
	char                   *directory = make_directory();
	struct sessd_pam_config config = {
		.socket_path = "/tmp/not-used",
		.spool_dir = directory,
		.timeout_ms = 100,
	};
	struct sessd_pam_identity     identity;
	struct sessd_pam_session_data data;

	ASSERT_TRUE(directory != NULL);
	make_identity(&identity);
	identity.container = CONTAINER_HEX_A;
	fake_reset();
	ASSERT_EQ_INT(sessd_pam_session_open(&config, &identity, &fake_ops, &fake, &data), 0);
	ASSERT_TRUE(fake.last_has_use_peer_identity);
	ASSERT_TRUE(fake.last_use_peer_identity);
	ASSERT_TRUE(!fake.last_has_pid);
	ASSERT_TRUE(strcmp(fake.last_container, CONTAINER_HEX_A) == 0);

	identity.container = NULL;
	fake_reset();
	ASSERT_EQ_INT(sessd_pam_session_open(&config, &identity, &fake_ops, &fake, &data), 0);
	ASSERT_TRUE(fake.last_has_use_peer_identity);
	ASSERT_TRUE(fake.last_use_peer_identity);
	ASSERT_TRUE(fake.last_container[0] == '\0');

	identity.container = "lxc-name";
	fake_reset();
	ASSERT_EQ_INT(sessd_pam_record_failure(&config, &identity, &fake_ops, &fake), 0);
	ASSERT_TRUE(fake.last_has_use_peer_identity);
	ASSERT_TRUE(fake.last_use_peer_identity);
	ASSERT_TRUE(strcmp(fake.last_container, "lxc-name") == 0);

	remove_directory(directory);
	free(directory);
	return 0;
}

static int
test_spool_peer_replay(void)
{
	char                   *directory = make_directory();
	struct sessd_pam_config config = {
		.socket_path = "/tmp/not-used",
		.spool_dir = directory,
		.timeout_ms = 100,
	};
	struct sessd_pam_identity     identity;
	struct sessd_pam_session_data data;
	json_t                       *spooled;

	ASSERT_TRUE(directory != NULL);
	make_identity(&identity);
	identity.container = CONTAINER_HEX_A;
	fake_reset();
	fake.login_rc = -ECONNREFUSED;
	ASSERT_EQ_INT(sessd_pam_session_open(&config, &identity, &fake_ops, &fake, &data), 0);
	ASSERT_EQ_INT((int)count_json_files(directory), 1);
	spooled = load_single_spool_json(directory);
	ASSERT_TRUE(spooled != NULL);
	ASSERT_TRUE(json_object_get(spooled, "use_peer_pid") == NULL);
	ASSERT_TRUE(json_object_get(spooled, "pid") == NULL);
	ASSERT_TRUE(json_object_get(spooled, "pid_start_ticks") == NULL);
	ASSERT_TRUE(json_object_get(spooled, "boot_id") == NULL);
	ASSERT_EQ_INT((int)json_integer_value(json_object_get(spooled, "version")),
	              SESSD_SPOOL_EVENT_VERSION);
	ASSERT_TRUE(strcmp(json_string_value(json_object_get(spooled, "container")),
	                   CONTAINER_HEX_A) == 0);
	json_decref(spooled);

	fake_reset();
	ASSERT_EQ_INT(sessd_pam_replay(&config, &fake_ops, &fake), 0);
	ASSERT_EQ_INT((int)count_json_files(directory), 0);
	ASSERT_TRUE(fake.last_has_use_peer_identity);
	ASSERT_TRUE(!fake.last_use_peer_identity);
	ASSERT_TRUE(!fake.last_has_pid);
	ASSERT_TRUE(strcmp(fake.last_container, CONTAINER_HEX_A) == 0);

	remove_directory(directory);
	free(directory);
	return 0;
}

static int
test_offline_logout_replay(void)
{
	char                   *directory = make_directory();
	struct sessd_pam_config config = {
		.socket_path = "/tmp/not-used",
		.spool_dir = directory,
		.timeout_ms = 100,
	};
	struct sessd_pam_identity     identity;
	struct sessd_pam_session_data data;
	json_t                       *spooled;

	ASSERT_TRUE(directory != NULL);
	make_identity(&identity);
	data = (struct sessd_pam_session_data){ 0 };
	copy_text_value(data.event_id, sizeof(data.event_id),
	                "01900000-0000-7000-8000-00000000000a");
	fake_reset();
	fake.logout_rc = -ECONNREFUSED;
	ASSERT_EQ_INT(sessd_pam_session_close(&config, &data, &identity, &fake_ops, &fake), 0);
	ASSERT_EQ_INT((int)count_json_files(directory), 1);
	spooled = load_single_spool_json(directory);
	ASSERT_TRUE(spooled != NULL);
	ASSERT_TRUE(strcmp(json_string_value(json_object_get(spooled, "login_event_id")),
	                   data.event_id) == 0);
	json_decref(spooled);

	fake_reset();
	ASSERT_EQ_INT(sessd_pam_replay(&config, &fake_ops, &fake), 0);
	ASSERT_EQ_INT((int)count_json_files(directory), 0);
	ASSERT_EQ_INT(fake.logout_calls, 1);
	ASSERT_TRUE(!fake.last_has_session);
	ASSERT_TRUE(fake.last_has_event);
	ASSERT_TRUE(strcmp(fake.last_event_id, data.event_id) == 0);

	remove_directory(directory);
	free(directory);
	return 0;
}

static int
test_api_version_rejects_future_major(void)
{
	char                   *directory = make_directory();
	struct sessd_pam_config config = {
		.socket_path = "/tmp/not-used",
		.spool_dir = directory,
		.timeout_ms = 100,
	};
	struct sessd_pam_identity     identity;
	struct sessd_pam_session_data data;

	ASSERT_TRUE(directory != NULL);
	fake_reset();
	fake.api_version = SESSD_PAM_REQUIRED_API_VERSION + 1;
	make_identity(&identity);
	ASSERT_EQ_INT(sessd_pam_session_open(&config, &identity, &fake_ops, &fake, &data), 0);
	/* A future major is not a compatible minor: no request may be sent, and
	 * the event must stay durable in the spool. */
	ASSERT_EQ_INT(fake.login_calls, 0);
	ASSERT_EQ_INT((int)count_json_files(directory), 1);
	remove_directory(directory);
	free(directory);
	return 0;
}

static int
test_replay_preserves_login_timestamp(void)
{
	char                   *directory = make_directory();
	struct sessd_pam_config config = {
		.socket_path = "/tmp/not-used",
		.spool_dir = directory,
		.timeout_ms = 100,
	};
	struct sessd_pam_identity     identity;
	struct sessd_pam_session_data data;
	json_t                       *spooled;
	json_t                       *timestamp;
	int64_t                       spooled_timestamp = 0;

	ASSERT_TRUE(directory != NULL);
	fake_reset();
	make_identity(&identity);
	fake.login_rc = -ECONNREFUSED;
	ASSERT_EQ_INT(sessd_pam_session_open(&config, &identity, &fake_ops, &fake, &data), 0);
	ASSERT_EQ_INT((int)count_json_files(directory), 1);
	spooled = load_single_spool_json(directory);
	ASSERT_TRUE(spooled != NULL);
	timestamp = json_object_get(spooled, "timestamp_us");
	ASSERT_TRUE(json_is_integer(timestamp));
	spooled_timestamp = (int64_t)json_integer_value(timestamp);
	ASSERT_TRUE(spooled_timestamp > 0);
	json_decref(spooled);

	fake_reset();
	ASSERT_EQ_INT(sessd_pam_replay(&config, &fake_ops, &fake), 0);
	ASSERT_EQ_INT((int)count_json_files(directory), 0);
	/* Replay must send the original login time, not the replay time. */
	ASSERT_TRUE(fake.last_has_timestamp_us);
	ASSERT_EQ_INT(fake.last_timestamp_us, spooled_timestamp);

	remove_directory(directory);
	free(directory);
	return 0;
}

static const struct sessd_test_case cases[] = {
	RUN_TEST(test_open_and_close),
	RUN_TEST(test_transient_and_replay),
	RUN_TEST(test_permanent_and_version_skew),
	RUN_TEST(test_logout_not_found_kept),
	RUN_TEST(test_logout_invalid_argument_is_permanent),
	RUN_TEST(test_logout_uses_login_event_id),
	RUN_TEST(test_logout_transient_kept_until_cleanup),
	RUN_TEST(test_spool_ordering_and_cleanup),
	RUN_TEST(test_varlink_client),
	RUN_TEST(test_varlink_client_timeout),
	RUN_TEST(test_varlink_client_timeout_500),
	RUN_TEST(test_pam_authfail_and_setcred),
	RUN_TEST(test_pam_hooks),
	RUN_TEST(test_pam_hooks_version_skew),
	RUN_TEST(test_pam_close_without_data),
	RUN_TEST(test_spool_edge_cases),
	RUN_TEST(test_spool_directory_security),
	RUN_TEST(test_spool_trust_boundary),
	RUN_TEST(test_spool_init_failure_is_safe),
	RUN_TEST(test_spool_event_id_validation),
	RUN_TEST(test_identity_control_chars_are_sanitized),
	RUN_TEST(test_null_transport_response_keeps_spool),
	RUN_TEST(test_null_spool_config),
	RUN_TEST(test_record_failure),
	RUN_TEST(test_parse_cgroup),
	RUN_TEST(test_cgroup_output_bounds),
	RUN_TEST(test_parse_mountinfo),
	RUN_TEST(test_resolve_container_files),
	RUN_TEST(test_identity_container),
	RUN_TEST(test_spool_peer_replay),
	RUN_TEST(test_api_version_rejects_future_major),
	RUN_TEST(test_replay_preserves_login_timestamp),
	RUN_TEST(test_offline_logout_replay),
	RUN_TEST(test_varlink_client_errors),
	RUN_TEST(test_varlink_client_einprogress),
	RUN_TEST(test_varlink_client_connect_error),
	RUN_TEST(test_varlink_client_frames),
	RUN_TEST(test_varlink_client_eintr),
	RUN_TEST(test_varlink_client_backpressure),
	RUN_TEST(test_guards),
	RUN_TEST(test_pam_truncates_oversized_optional_identity),
};

TEST_MAIN(cases)

// NOLINTEND(clang-analyzer-unix.Malloc,clang-analyzer-core.uninitialized.Assign)
