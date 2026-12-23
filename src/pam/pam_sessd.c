/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "sessd/pam_sessd.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <security/pam_ext.h>
#include <security/pam_modules.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <syslog.h>
#include <unistd.h>

#include "pam_internal.h"
#include "sessd/common.h"
#include "sessd/log.h"
#include "sessd/pam_proc_identity.h"
#include "sessd/spool.h"
#include "sessd/util_string.h"
#include "sessd/util_time.h"
#include "sessd/util_uuid.h"

#if defined(__GNUC__) || defined(__clang__)
#	define SESSD_PAM_EXPORT __attribute__((visibility("default")))
#else
#	define SESSD_PAM_EXPORT
#endif

#define SESSD_PAM_DATA_KEY "sessd.session"
#define SESSD_PAM_BOOT_ID_PATH "/proc/sys/kernel/random/boot_id"
#define SESSD_PAM_STAT_SIZE 4096U

SESSD_PAM_EXPORT int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc,
                                         const char **argv);
SESSD_PAM_EXPORT int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv);
SESSD_PAM_EXPORT int pam_sm_open_session(pam_handle_t *pamh, int flags, int argc,
                                         const char **argv);
SESSD_PAM_EXPORT int pam_sm_close_session(pam_handle_t *pamh, int flags, int argc,
                                          const char **argv);

/**
 * struct default_client_ctx - adapter context for the production transport.
 *
 * config is borrowed from the PAM stack options, not owned here. It points at
 * a local variable in the PAM hook, so it must not outlive that call: the
 * daemon call is synchronous and the adapter never caches this pointer.
 */
struct default_client_ctx {
	const struct sessd_pam_config *config;
};

/**
 * struct replay_ctx - context passed through sessd_spool_replay().
 *
 * config, ops, and ops_ctx are borrowed from the caller for the whole replay
 * pass; the replay callback must not stash them past it. The spool itself is
 * local to sessd_pam_replay() and dies with that frame.
 */
struct replay_ctx {
	const struct sessd_pam_config     *config;
	const struct sessd_pam_client_ops *ops;
	void                              *ops_ctx;
};

static int
default_client_call(void *ctx, const char *method, json_t *parameters, json_t **response_out)
{
	const struct default_client_ctx *client = ctx;

	return sessd_varlink_client_call(client->config->socket_path, client->config->timeout_ms,
	                                 method, parameters, response_out);
}

static const struct sessd_pam_client_ops default_client_ops = {
	.call = default_client_call,
};

static const char *
text_or_empty(const char *value)
{
	return value == NULL ? "" : value;
}

static int
read_boot_id(char *out, size_t size)
{
	char    buffer[SESSD_MAX_BOOT_ID_LEN];
	ssize_t count;
	size_t  length;
	int     fd;

	if (out == NULL || size == 0U) {
		return -EINVAL;
	}
	out[0] = '\0';
	fd = open(SESSD_PAM_BOOT_ID_PATH, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		return -errno;
	}
	count = read(fd, buffer, sizeof(buffer) - 1U);
	if (count < 0) {
		int saved_errno = errno;

		(void)close(fd);
		return -saved_errno;
	}
	(void)close(fd);
	length = (size_t)count;
	while (length > 0U && (buffer[length - 1U] == '\n' || buffer[length - 1U] == '\r')) {
		length -= 1U;
	}
	buffer[length] = '\0';
	return sessd_strlcpy(out, size, buffer);
}

static int
read_self_start_ticks(int64_t *out_ticks)
{
	static const char path[] = "/proc/self/stat";
	char              buffer[SESSD_PAM_STAT_SIZE];
	const char       *cursor;
	const char       *close_paren;
	ssize_t           count;
	int               fd;
	int               field;

	*out_ticks = 0;
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		return -errno;
	}
	count = read(fd, buffer, sizeof(buffer) - 1U);
	if (count < 0) {
		int saved_errno = errno;

		(void)close(fd);
		return -saved_errno;
	}
	(void)close(fd);
	buffer[count] = '\0';
	/* Start from the last ')' because field 2 (comm) may contain spaces and
	 * even parentheses; counting from the left shift every later field. */
	close_paren = strrchr(buffer, ')');
	if (close_paren == NULL) {
		return -EINVAL;
	}
	cursor = close_paren + 1;
	while (*cursor == ' ') {
		++cursor;
	}
	for (field = 3; field < 22; ++field) {
		while (*cursor != '\0' && *cursor != ' ') {
			++cursor;
		}
		while (*cursor == ' ') {
			++cursor;
		}
		if (*cursor == '\0') {
			return -EINVAL;
		}
	}
	{
		char     *end = NULL;
		long long ticks;

		errno = 0;
		ticks = strtoll(cursor, &end, 10);
		if (end == cursor || errno != 0 || ticks < 0) {
			return -EINVAL;
		}
		*out_ticks = (int64_t)ticks;
	}
	return 0;
}

static bool
looks_like_ip(const char *value)
{
	bool has_colon = false;
	bool has_dot = false;

	if (value == NULL || value[0] == '\0') {
		return false;
	}
	for (size_t index = 0; index < SESSD_MAX_HOST_LEN; ++index) {
		char character = value[index];

		if (character == '\0') {
			return has_colon || has_dot;
		}
		if (character == ':') {
			has_colon = true;
		} else if (character == '.') {
			has_dot = true;
		} else if (!isdigit((unsigned char)character)) {
			return false;
		}
	}
	/* Overlong PAM_RHOST is rejected later in event_from_identity; scanning
	 * an attacker-supplied unbounded string here would only waste cycles in a
	 * PAM hook, so a name that long is simply not an IP for our purposes. */
	return false;
}

static int
check_api_version(const struct sessd_pam_client_ops *ops, void *ops_ctx)
{
	json_t *parameters = json_object();
	json_t *response = NULL;
	json_t *body;
	json_t *api_version;
	int     rc;

	if (parameters == NULL) {
		return -ENOMEM;
	}
	rc = ops->call(ops_ctx, "org.varlink.service.GetInfo", parameters, &response);
	json_decref(parameters);
	if (rc != 0) {
		json_decref(response);
		return rc;
	}
	body = json_object_get(response, "parameters");
	api_version = json_object_get(body, "api_version");
	if (!json_is_integer(api_version) ||
	    json_integer_value(api_version) != SESSD_PAM_REQUIRED_API_VERSION) {
		json_decref(response);
		return -EPROTO;
	}
	json_decref(response);
	return 0;
}

static const char *
response_error(json_t *response)
{
	json_t *error = json_object_get(response, "error");

	return json_is_string(error) ? json_string_value(error) : NULL;
}

static bool
error_is_permanent(const char *code)
{
	return code != NULL && (strcmp(code, "io.sessd.Error.InvalidArgument") == 0 ||
	                        strcmp(code, "io.sessd.Error.PermissionDenied") == 0);
}

static enum sessd_spool_result
classify_response(int transport_rc, json_t *response, enum sessd_spool_kind kind)
{
	const char *code;

	(void)kind;

	if (transport_rc != 0) {
		return SESSD_SPOOL_TRANSIENT_DOWN;
	}
	if (response == NULL) {
		/* A test adapter can return success with no response object. Treating
		 * that as success is not safe: the audit event would be dropped before
		 * the daemon ever saw it, so keep it and retry as transient. */
		return SESSD_SPOOL_TRANSIENT_OTHER;
	}
	code = response_error(response);
	if (code == NULL) {
		return SESSD_SPOOL_SUCCESS;
	}
	if (error_is_permanent(code)) {
		return SESSD_SPOOL_PERMANENT;
	}
	return SESSD_SPOOL_TRANSIENT_OTHER;
}

static void
log_spool_retry(int rc, json_t *response)
{
	const char *detail;

	if (rc != 0) {
		detail = strerror(-rc);
	} else {
		const char *code = response_error(response);

		if (code == NULL || strcmp(code, "io.sessd.Error.DatabaseUnavailable") != 0) {
			return;
		}
		detail = code;
	}
	sessd_log_security(LOG_WARNING, "sessd-pam: daemon unavailable, spooling: %s\n", detail);
}

static void
event_init(struct sessd_spool_event *event, enum sessd_spool_kind kind)
{
	*event = (struct sessd_spool_event){ 0 };
	event->version = SESSD_SPOOL_EVENT_VERSION;
	event->kind = kind;
}

static int
copy_identity_text(char *destination, size_t size, const char *source)
{
	size_t length;

	if (source == NULL) {
		source = "";
	}
	length = strnlen(source, size);
	if (length >= size) {
		return -EINVAL;
	}
	for (size_t index = 0; index <= length; ++index) {
		destination[index] = source[index];
	}
	sessd_sanitize_text(destination);
	return 0;
}

/**
 * copy_optional_identity_text() - bounded copy for fields that may be lost.
 *
 * PAM_TTY and PAM_RHOST are attacker-influenced, so a huge value is easy to
 * supply. Dropping the whole login event because one optional field is too
 * long is worse than recording a trimmed value: keep the event, truncate and
 * sanitize the field, and leave a warning so the truncation is still visible.
 */
static void
copy_optional_identity_text(char *destination, size_t size, const char *source, const char *field)
{
	size_t length;

	if (size == 0U) {
		return;
	}
	length = source == NULL ? 0U : strnlen(source, size);
	sessd_copy_truncate(destination, size, source);
	sessd_sanitize_text(destination);
	if (length >= size) {
		sessd_log_warn("sessd-pam: %s exceeds %zu bytes; truncated\n", field, size - 1U);
	}
}

static int
event_from_identity(struct sessd_spool_event *event, const char *event_id,
                    const struct sessd_pam_identity *identity)
{
	int64_t now_us = 0;

	if (sessd_time_now_us(&now_us) != 0) {
		return -EIO;
	}
	event_init(event, SESSD_SPOOL_LOGIN_CONFIRMED);
	if (copy_identity_text(event->event_id, sizeof(event->event_id), event_id) != 0 ||
	    copy_identity_text(event->user, sizeof(event->user), identity->user) != 0) {
		return -EINVAL;
	}
	copy_optional_identity_text(event->tty, sizeof(event->tty), text_or_empty(identity->tty),
	                            "tty");
	copy_optional_identity_text(event->host, sizeof(event->host), text_or_empty(identity->host),
	                            "host");
	copy_optional_identity_text(event->service, sizeof(event->service),
	                            text_or_empty(identity->service), "service");
	copy_optional_identity_text(event->source_ip, sizeof(event->source_ip),
	                            text_or_empty(identity->source_ip), "source_ip");
	copy_optional_identity_text(event->container, sizeof(event->container),
	                            text_or_empty(identity->container), "container");
	copy_optional_identity_text(event->boot_id, sizeof(event->boot_id),
	                            text_or_empty(identity->boot_id), "boot_id");
	event->pid = identity->pid;
	event->pid_start_ticks = identity->pid_start_ticks;
	event->timestamp_us = now_us;
	return 0;
}

static bool
spool_event_write(struct sessd_spool *spool, const char *directory,
                  const struct sessd_spool_event *event)
{
	int rc;

	*spool = (struct sessd_spool){ 0 };
	rc = sessd_spool_init(spool, directory);
	if (rc != 0) {
		sessd_log_security(LOG_WARNING, "sessd-pam: cannot open spool %s: %s\n",
		                   directory == NULL ? "(null)" : directory, strerror(-rc));
		return false;
	}
	rc = sessd_spool_write(spool, event);
	if (rc == -ENOSPC) {
		/* PAM hooks must not fail a login over a full spool, but silent loss
		 * of the audit trail is not acceptable either; make it loud. */
		sessd_log_fatal("sessd-pam: spool quota exhausted; event %s was not persisted\n",
		                event->event_id);
	} else if (rc != 0) {
		/* EIO/EACCES is not a quota error: the hook still succeeds, but the
		 * event may be gone. Log it so the admin can go find the spool fault.
		 * Only an event that is actually on disk may be removed on success. */
		sessd_log_security(LOG_WARNING, "sessd-pam: cannot spool event %s: %s\n",
		                   event->event_id, strerror(-rc));
		return false;
	}
	return true;
}

static int
set_string(json_t *object, const char *key, const char *value)
{
	return json_object_set_new(object, key, json_string(value)) == 0 ? 0 : -1;
}

static int
set_integer(json_t *object, const char *key, int64_t value)
{
	return json_object_set_new(object, key, json_integer((json_int_t)value)) == 0 ? 0 : -1;
}

static int
set_boolean(json_t *object, const char *key, bool value)
{
	return json_object_set_new(object, key, json_boolean(value)) == 0 ? 0 : -1;
}

static json_t *
event_parameters(const struct sessd_spool_event *event, bool live, const char *login_event_id)
{
	json_t *parameters = json_object();
	bool    is_logout = event->kind == SESSD_SPOOL_LOGOUT;

	if (parameters == NULL) {
		return NULL;
	}
	/* io.sessd.Logout requires exactly one of session_id or event_id. Prefer
	 * the session id, because it is what the daemon can resolve; if we lack it,
	 * fall back to the *login* event id from PAM session data. A fresh logout
	 * UUID would look valid but maps to no session, so the logout would be lost.
	 * event->event_id is only the spool file name here. For login/failed the
	 * event_id is the idempotency key and has to be sent always. */
	if (((!is_logout || event->session_id[0] == '\0') &&
	     set_string(parameters, "event_id",
	                (is_logout && login_event_id != NULL && login_event_id[0] != '\0')
				? login_event_id
				: event->event_id) != 0) ||
	    set_string(parameters, "user", event->user) != 0 ||
	    (event->session_id[0] != '\0' &&
	     set_string(parameters, "session_id", event->session_id) != 0) ||
	    (event->tty[0] != '\0' && set_string(parameters, "tty", event->tty) != 0) ||
	    (event->host[0] != '\0' && set_string(parameters, "host", event->host) != 0) ||
	    (event->service[0] != '\0' && set_string(parameters, "service", event->service) != 0) ||
	    (event->source_ip[0] != '\0' &&
	     set_string(parameters, "source_ip", event->source_ip) != 0) ||
	    (event->container[0] != '\0' &&
	     set_string(parameters, "container", event->container) != 0)) {
		json_decref(parameters);
		return NULL;
	}
	if (event->kind == SESSD_SPOOL_LOGIN_CONFIRMED || event->kind == SESSD_SPOOL_LOGIN_FAILED) {
		bool use_peer_pid = live && event->use_peer_pid;

		if (set_boolean(parameters, "use_peer_pid", use_peer_pid) != 0) {
			json_decref(parameters);
			return NULL;
		}
	} else {
		if ((event->pid > 0 && set_integer(parameters, "pid", event->pid) != 0) ||
		    (event->pid_start_ticks > 0 &&
		     set_integer(parameters, "pid_start_ticks", event->pid_start_ticks) != 0)) {
			json_decref(parameters);
			return NULL;
		}
	}
	if (event->boot_id[0] != '\0' && set_string(parameters, "boot_id", event->boot_id) != 0) {
		json_decref(parameters);
		return NULL;
	}
	if (event->kind == SESSD_SPOOL_LOGOUT) {
		if (set_integer(parameters, "logout_us", event->timestamp_us) != 0) {
			json_decref(parameters);
			return NULL;
		}
	} else if (event->kind == SESSD_SPOOL_LOGIN_FAILED ||
	           event->kind == SESSD_SPOOL_LOGIN_CONFIRMED) {
		if (set_integer(parameters, "timestamp_us", event->timestamp_us) != 0) {
			json_decref(parameters);
			return NULL;
		}
	}
	return parameters;
}

static void
session_data_init(struct sessd_pam_session_data *data)
{
	*data = (struct sessd_pam_session_data){ 0 };
}

static int
session_data_from_response(struct sessd_pam_session_data *data, json_t *response)
{
	json_t *body = json_object_get(response, "parameters");
	json_t *session_id = json_object_get(body, "session_id");

	if (json_is_string(session_id)) {
		return sessd_strlcpy(data->session_id, sizeof(data->session_id),
		                     json_string_value(session_id));
	}
	return 0;
}

static enum sessd_spool_result
replay_dispatch(void *ctx, const struct sessd_spool_event *event)
{
	struct replay_ctx      *replay = ctx;
	const char             *method;
	json_t                 *parameters;
	json_t                 *response = NULL;
	enum sessd_spool_result result;
	int                     rc;

	switch (event->kind) {
	case SESSD_SPOOL_LOGIN_CONFIRMED:
		method = "io.sessd.LoginConfirmed";
		break;
	case SESSD_SPOOL_LOGOUT:
		method = "io.sessd.Logout";
		break;
	case SESSD_SPOOL_LOGIN_FAILED:
		method = "io.sessd.LoginFailed";
		break;
	default:
		return SESSD_SPOOL_PERMANENT;
	}
	parameters = event_parameters(event, false, NULL);
	if (parameters == NULL) {
		return SESSD_SPOOL_TRANSIENT_OTHER;
	}
	rc = replay->ops->call(replay->ops_ctx, method, parameters, &response);
	json_decref(parameters);
	if (rc != 0) {
		json_decref(response);
		return SESSD_SPOOL_TRANSIENT_DOWN;
	}
	result = classify_response(0, response, event->kind);
	json_decref(response);
	return result;
}

int
sessd_pam_replay(const struct sessd_pam_config *config, const struct sessd_pam_client_ops *ops,
                 void *ops_ctx)
{
	struct sessd_spool spool;
	struct replay_ctx  replay;
	int64_t            now_us = 0;

	if (config == NULL || config->spool_dir == NULL || ops == NULL) {
		return -EINVAL;
	}
	{
		int rc = sessd_spool_init(&spool, config->spool_dir);

		if (rc != 0) {
			sessd_log_security(LOG_WARNING, "sessd-pam: cannot open spool %s: %s\n",
			                   config->spool_dir, strerror(-rc));
			return 0;
		}
	}
	replay.config = config;
	replay.ops = ops;
	replay.ops_ctx = ops_ctx;
	if (check_api_version(ops, ops_ctx) == 0) {
		(void)sessd_spool_replay(&spool, replay_dispatch, &replay, NULL);
	}
	if (sessd_time_now_us(&now_us) == 0) {
		(void)sessd_spool_cleanup(&spool, now_us, NULL);
	}
	return 0;
}

int
sessd_pam_record_failure(const struct sessd_pam_config     *config,
                         const struct sessd_pam_identity   *identity,
                         const struct sessd_pam_client_ops *ops, void *ops_ctx)
{
	struct sessd_spool       spool;
	struct sessd_spool_event event;
	json_t                  *parameters;
	json_t                  *response = NULL;
	char                     event_id[SESSD_UUID_STR_LEN];
	bool                     spool_ready;
	int                      rc;

	if (config == NULL || config->spool_dir == NULL || identity == NULL || ops == NULL ||
	    identity->user == NULL || identity->user[0] == '\0') {
		return -EINVAL;
	}
	if (sessd_uuid_v7(event_id) != 0) {
		return -EIO;
	}
	rc = event_from_identity(&event, event_id, identity);
	if (rc != 0) {
		return rc;
	}
	event.kind = SESSD_SPOOL_LOGIN_FAILED;
	event.use_peer_pid = true;
	spool_ready = spool_event_write(&spool, config->spool_dir, &event);
	rc = check_api_version(ops, ops_ctx);
	if (rc != 0) {
		return 0;
	}
	parameters = event_parameters(&event, true, NULL);
	if (parameters == NULL) {
		return 0;
	}
	rc = ops->call(ops_ctx, "io.sessd.LoginFailed", parameters, &response);
	json_decref(parameters);
	log_spool_retry(rc, response);
	if (rc == 0) {
		enum sessd_spool_result result =
			classify_response(0, response, SESSD_SPOOL_LOGIN_FAILED);

		if ((result == SESSD_SPOOL_SUCCESS || result == SESSD_SPOOL_PERMANENT) &&
		    spool_ready) {
			(void)sessd_spool_remove(&spool, event_id);
		}
	}
	json_decref(response);
	return 0;
}

static int
open_event(const struct sessd_pam_config *config, const struct sessd_pam_identity *identity,
           const struct sessd_pam_client_ops *ops, void *ops_ctx,
           struct sessd_pam_session_data *out)
{
	struct sessd_spool       spool;
	struct sessd_spool_event event;
	json_t                  *parameters;
	json_t                  *response = NULL;
	char                     event_id[SESSD_UUID_STR_LEN];
	bool                     spool_ready;
	int                      rc;

	if (sessd_uuid_v7(event_id) != 0) {
		return -EIO;
	}
	rc = event_from_identity(&event, event_id, identity);
	if (rc != 0) {
		return rc;
	}
	event.use_peer_pid = true;
	spool_ready = spool_event_write(&spool, config->spool_dir, &event);
	if (sessd_strlcpy(out->event_id, sizeof(out->event_id), event_id) != 0) {
		return -EINVAL;
	}

	rc = check_api_version(ops, ops_ctx);
	if (rc != 0) {
		return 0;
	}
	parameters = event_parameters(&event, true, NULL);
	if (parameters == NULL) {
		return 0;
	}
	rc = ops->call(ops_ctx, "io.sessd.LoginConfirmed", parameters, &response);
	json_decref(parameters);
	log_spool_retry(rc, response);
	if (rc == 0) {
		enum sessd_spool_result result =
			classify_response(0, response, SESSD_SPOOL_LOGIN_CONFIRMED);

		if (result == SESSD_SPOOL_SUCCESS &&
		    session_data_from_response(out, response) != 0) {
			json_decref(response);
			return -EINVAL;
		}
		if ((result == SESSD_SPOOL_SUCCESS || result == SESSD_SPOOL_PERMANENT) &&
		    spool_ready) {
			(void)sessd_spool_remove(&spool, event_id);
		}
	}
	json_decref(response);
	return 0;
}

static int
close_event(const struct sessd_pam_config *config, const struct sessd_pam_session_data *session,
            const struct sessd_pam_identity *identity, const struct sessd_pam_client_ops *ops,
            void *ops_ctx)
{
	struct sessd_spool       spool;
	struct sessd_spool_event event;
	json_t                  *parameters;
	json_t                  *response = NULL;
	char                     event_id[SESSD_UUID_STR_LEN];
	bool                     spool_ready;
	int                      rc;

	if (sessd_uuid_v7(event_id) != 0) {
		return -EIO;
	}
	rc = event_from_identity(&event, event_id, identity);
	if (rc != 0) {
		return rc;
	}
	event.kind = SESSD_SPOOL_LOGOUT;
	if (sessd_strlcpy(event.session_id, sizeof(event.session_id), session->session_id) != 0) {
		return -EINVAL;
	}

	spool_ready = spool_event_write(&spool, config->spool_dir, &event);
	rc = check_api_version(ops, ops_ctx);
	if (rc != 0) {
		return 0;
	}
	parameters = event_parameters(&event, false, session->event_id);
	if (parameters == NULL) {
		return 0;
	}
	rc = ops->call(ops_ctx, "io.sessd.Logout", parameters, &response);
	json_decref(parameters);
	log_spool_retry(rc, response);
	if (rc == 0) {
		enum sessd_spool_result result = classify_response(0, response, SESSD_SPOOL_LOGOUT);

		if ((result == SESSD_SPOOL_SUCCESS || result == SESSD_SPOOL_PERMANENT) &&
		    spool_ready) {
			(void)sessd_spool_remove(&spool, event_id);
		}
	}
	json_decref(response);
	return 0;
}

int
sessd_pam_session_open(const struct sessd_pam_config     *config,
                       const struct sessd_pam_identity   *identity,
                       const struct sessd_pam_client_ops *ops, void *ops_ctx,
                       struct sessd_pam_session_data *out)
{
	if (config == NULL || config->spool_dir == NULL || identity == NULL || ops == NULL ||
	    out == NULL || identity->user == NULL || identity->user[0] == '\0') {
		return -EINVAL;
	}
	session_data_init(out);
	(void)sessd_pam_replay(config, ops, ops_ctx);
	return open_event(config, identity, ops, ops_ctx, out);
}

int
sessd_pam_session_close(const struct sessd_pam_config       *config,
                        const struct sessd_pam_session_data *session,
                        const struct sessd_pam_identity     *identity,
                        const struct sessd_pam_client_ops *ops, void *ops_ctx)
{
	if (config == NULL || config->spool_dir == NULL || session == NULL || identity == NULL ||
	    ops == NULL || identity->user == NULL || identity->user[0] == '\0') {
		return -EINVAL;
	}
	(void)sessd_pam_replay(config, ops, ops_ctx);
	return close_event(config, session, identity, ops, ops_ctx);
}

static void
parse_args(int argc, const char **argv, struct sessd_pam_config *config)
{
	for (int index = 0; index < argc; ++index) {
		if (strncmp(argv[index], "socket_path=", 12U) == 0) {
			config->socket_path = argv[index] + 12;
		} else if (strncmp(argv[index], "spool_dir=", 10U) == 0) {
			config->spool_dir = argv[index] + 10;
		} else if (strncmp(argv[index], "timeout_ms=", 11U) == 0) {
			char *end = NULL;
			long  value = strtol(argv[index] + 11, &end, 10);

			if (end != argv[index] + 11 && *end == '\0' && value > 0 && value <= 5000) {
				config->timeout_ms = (int)value;
			}
		}
	}
}

static void
log_ruser(pam_handle_t *pamh, const char *ruser)
{
	char sanitized[SESSD_MAX_USER_LEN];

	if (ruser == NULL || ruser[0] == '\0') {
		return;
	}
	/* PAM_RUSER is remote-originated: copying it into a bounded buffer and
	 * replacing C0/DEL keeps a forged newline or escape sequence from forging
	 * an extra syslog line. */
	sessd_copy_truncate(sanitized, sizeof(sanitized), ruser);
	sessd_sanitize_text(sanitized);
	pam_syslog(pamh, LOG_INFO, "sessd-pam: PAM_RUSER=%s", sanitized);
}

static void
gather_identity(pam_handle_t *pamh, struct sessd_pam_identity *identity, char *boot_id,
                size_t boot_id_size, char *container, size_t container_size)
{
	const void *item = NULL;

	*identity = (struct sessd_pam_identity){ 0 };
	if (pam_get_item(pamh, PAM_USER, &item) == PAM_SUCCESS) {
		identity->user = item;
	}
	item = NULL;
	if (pam_get_item(pamh, PAM_TTY, &item) == PAM_SUCCESS) {
		identity->tty = item;
	}
	item = NULL;
	if (pam_get_item(pamh, PAM_RHOST, &item) == PAM_SUCCESS) {
		identity->host = item;
	}
	item = NULL;
	if (pam_get_item(pamh, PAM_SERVICE, &item) == PAM_SUCCESS) {
		identity->service = item;
	}
	item = NULL;
	if (pam_get_item(pamh, PAM_RUSER, &item) == PAM_SUCCESS) {
		identity->ruser = item;
		/* PAM_RUSER is remote-originated and not persisted in the spool
		 * event (the daemon has no field for it). Log it anyway so an
		 * investigator can still correlate the session with the remote user. */
		log_ruser(pamh, identity->ruser);
	}
	identity->source_ip = looks_like_ip(identity->host) ? identity->host : "";
	container[0] = '\0';
	if (sessd_pam_resolve_container(SESSD_PAM_PROC_CGROUP_PATH, SESSD_PAM_PROC_MOUNTINFO_PATH,
	                                container, container_size) != 0) {
		pam_syslog(pamh, LOG_WARNING,
		           "sessd-pam: /proc/self/cgroup not available; container is unknown");
	}
	identity->container = container;
	if (container[0] != '\0') {
		/* In a private PID namespace /proc/self/status reports only the
		 * container-local PID. Recording it as a host PID is wrong and could
		 * point at a totally unrelated process, so leave it zero and let the
		 * daemon take the real host PID from SO_PEERCRED on the live call. */
		identity->pid = 0;
		identity->pid_start_ticks = 0;
	} else {
		identity->pid = getpid();
		if (read_self_start_ticks(&identity->pid_start_ticks) != 0) {
			identity->pid_start_ticks = 0;
		}
	}
	(void)read_boot_id(boot_id, boot_id_size);
	identity->boot_id = boot_id;
}

static void
free_session_data(pam_handle_t *pamh, void *data, int error_status)
{
	(void)pamh;
	(void)error_status;
	free(data);
}

static bool
has_arg(int argc, const char **argv, const char *wanted)
{
	for (int index = 0; index < argc; ++index) {
		if (strcmp(argv[index], wanted) == 0) {
			return true;
		}
	}
	return false;
}

/* Please don't segfault here: we're inside the sshd, and if you didn't keep a
 * spare root shell open, you're about to have a very interesting evening.
 * Times the author forgot this rule: 5 (and counting, LMAO). */
SESSD_PAM_EXPORT int
pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	struct sessd_pam_config config = {
		.socket_path = SESSD_PAM_DEFAULT_SOCKET_PATH,
		.spool_dir = SESSD_PAM_DEFAULT_SPOOL_DIR,
		.timeout_ms = SESSD_PAM_TIMEOUT_MS,
	};
	struct default_client_ctx client = { .config = &config };
	struct sessd_pam_identity identity;
	char                      boot_id[SESSD_MAX_BOOT_ID_LEN];
	char                      container[SESSD_MAX_CONTAINER_LEN];
	int                       rc;

	(void)flags;
	if (!has_arg(argc, argv, "authfail")) {
		return PAM_IGNORE;
	}
	parse_args(argc, argv, &config);
	gather_identity(pamh, &identity, boot_id, sizeof(boot_id), container, sizeof(container));
	if (identity.user == NULL || identity.user[0] == '\0') {
		return PAM_IGNORE;
	}
	rc = sessd_pam_record_failure(&config, &identity, &default_client_ops, &client);
	if (rc != 0) {
		pam_syslog(pamh, LOG_WARNING, "sessd-pam: cannot build failed-login event: %s",
		           strerror(-rc));
	}
	return PAM_IGNORE;
}

SESSD_PAM_EXPORT int
pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	(void)pamh;
	(void)flags;
	(void)argc;
	(void)argv;
	return PAM_SUCCESS;
}

SESSD_PAM_EXPORT int
pam_sm_open_session(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	struct sessd_pam_config config = {
		.socket_path = SESSD_PAM_DEFAULT_SOCKET_PATH,
		.spool_dir = SESSD_PAM_DEFAULT_SPOOL_DIR,
		.timeout_ms = SESSD_PAM_TIMEOUT_MS,
	};
	struct default_client_ctx      client = { .config = &config };
	struct sessd_pam_identity      identity;
	struct sessd_pam_session_data  data;
	struct sessd_pam_session_data *stored;
	char                           boot_id[SESSD_MAX_BOOT_ID_LEN];
	char                           container[SESSD_MAX_CONTAINER_LEN];
	int                            rc;

	(void)flags;
	parse_args(argc, argv, &config);
	gather_identity(pamh, &identity, boot_id, sizeof(boot_id), container, sizeof(container));
	rc = sessd_pam_session_open(&config, &identity, &default_client_ops, &client, &data);
	if (rc != 0) {
		pam_syslog(pamh, LOG_WARNING, "sessd-pam: cannot build login event: %s",
		           strerror(-rc));
		return PAM_SUCCESS;
	}
	stored = malloc(sizeof(*stored));
	if (stored == NULL) {
		pam_syslog(pamh, LOG_WARNING,
		           "sessd-pam: cannot store session data: out of memory");
		return PAM_SUCCESS;
	}
	*stored = data;
	if (pam_set_data(pamh, SESSD_PAM_DATA_KEY, stored, free_session_data) != PAM_SUCCESS) {
		pam_syslog(pamh, LOG_WARNING,
		           "sessd-pam: pam_set_data failed; close uses identity fallback");
		free(stored);
	}
	return PAM_SUCCESS;
}

SESSD_PAM_EXPORT int
pam_sm_close_session(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
	struct sessd_pam_config config = {
		.socket_path = SESSD_PAM_DEFAULT_SOCKET_PATH,
		.spool_dir = SESSD_PAM_DEFAULT_SPOOL_DIR,
		.timeout_ms = SESSD_PAM_TIMEOUT_MS,
	};
	struct default_client_ctx            client = { .config = &config };
	struct sessd_pam_identity            identity;
	struct sessd_pam_session_data        empty;
	const void                          *item = NULL;
	const struct sessd_pam_session_data *session;
	char                                 boot_id[SESSD_MAX_BOOT_ID_LEN];
	char                                 container[SESSD_MAX_CONTAINER_LEN];
	int                                  rc;

	(void)flags;
	parse_args(argc, argv, &config);
	gather_identity(pamh, &identity, boot_id, sizeof(boot_id), container, sizeof(container));
	empty = (struct sessd_pam_session_data){ 0 };
	session = &empty;
	if (pam_get_data(pamh, SESSD_PAM_DATA_KEY, &item) == PAM_SUCCESS && item != NULL) {
		session = item;
	}
	rc = sessd_pam_session_close(&config, session, &identity, &default_client_ops, &client);
	if (rc != 0) {
		pam_syslog(pamh, LOG_WARNING, "sessd-pam: cannot build logout event: %s",
		           strerror(-rc));
	}
	return PAM_SUCCESS;
}
