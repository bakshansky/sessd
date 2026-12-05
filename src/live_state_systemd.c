/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#ifdef HAVE_SYSTEMD

#	include "sessd/live_state.h"

#	include <errno.h>
#	include <stdbool.h>
#	include <stddef.h>
#	include <stdlib.h>
#	include <string.h>
#	include <sys/types.h>
#	include <time.h>

#	include <systemd/sd-bus.h>
#	include <systemd/sd-login.h>

#	include "sessd/common.h"
#	include "sessd/live_state.h"

static int
real_get_sessions(char ***out)
{
	/* sd_get_sessions() returns the session count on success and a negative
	 * errno on failure. The count is not needed because the array is
	 * NULL-terminated; using it would only invite an off-by-one. */
	return sd_get_sessions(out);
}

static void
real_free_sessions(char **sessions)
{
	if (sessions == NULL) {
		return;
	}
	for (size_t index = 0; sessions[index] != NULL; ++index) {
		free(sessions[index]);
	}
	free((void *)sessions);
}

static int
real_get_user(const char *session, char **out)
{
	int rc = sd_session_get_username(session, out);

	if (rc == -ENODATA) {
		/* logind reports ENODATA for an unset field, not for a broken
		 * session. An empty string keeps the caller's display logic simple
		 * instead of treating every such session as an error. */
		*out = strdup("");
		return *out == NULL ? -ENOMEM : 0;
	}
	return rc;
}

static int
real_get_tty(const char *session, char **out)
{
	int rc = sd_session_get_tty(session, out);

	if (rc == -ENODATA) {
		*out = strdup("");
		return *out == NULL ? -ENOMEM : 0;
	}
	return rc;
}

static int
real_get_service(const char *session, char **out)
{
	int rc = sd_session_get_service(session, out);

	if (rc == -ENODATA) {
		*out = strdup("");
		return *out == NULL ? -ENOMEM : 0;
	}
	return rc;
}

static int
real_get_host(const char *session, char **out)
{
	int rc = sd_session_get_remote_host(session, out);

	if (rc == -ENODATA) {
		*out = strdup("");
		return *out == NULL ? -ENOMEM : 0;
	}
	return rc;
}

static int
real_get_leader(const char *session, pid_t *out)
{
	return sd_session_get_leader(session, out);
}

static int
build_session_path(const char *session, char *path, size_t size)
{
	static const char prefix[] = "/org/freedesktop/login1/session/";
	size_t            prefix_length = sizeof(prefix) - 1U;
	size_t            session_length = strlen(session);
	size_t            index;

	if (prefix_length + session_length + 1U > size) {
		return -ENAMETOOLONG;
	}
	for (index = 0; index < prefix_length; ++index) {
		path[index] = prefix[index];
	}
	for (index = 0; index < session_length; ++index) {
		path[prefix_length + index] = session[index];
	}
	path[prefix_length + session_length] = '\0';
	return 0;
}

static int
real_get_start_time(const char *session, int64_t *out_us)
{
	uint64_t usec = 0;
	int      rc;

	if (session == NULL || out_us == NULL) {
		return -EINVAL;
	}
	rc = sd_session_get_start_time(session, &usec);
	if (rc < 0) {
		return rc;
	}
	*out_us = (int64_t)usec;
	return 0;
}

static int
real_get_idle(void *bus, const char *session, bool *known, int64_t *idle_us)
{
	char            path[128];
	sd_bus_error    error = SD_BUS_ERROR_NULL;
	sd_bus_message *reply = NULL;
	int             hint = 0;
	int             rc;

	if (bus == NULL || session == NULL || known == NULL || idle_us == NULL) {
		return -EINVAL;
	}
	*known = false;
	*idle_us = 0;
	if (build_session_path(session, path, sizeof(path)) != 0) {
		/* An overlong session id is not a reason to fail live-state
		 * refresh: report "idle unknown" and let the caller keep its last
		 * value. */
		return 0;
	}
	rc = sd_bus_get_property((sd_bus *)bus, "org.freedesktop.login1", path,
	                         "org.freedesktop.login1.Session", "IdleHint", &error, &reply, "b");
	if (rc < 0) {
		sd_bus_error_free(&error);
		return 0;
	}
	rc = sd_bus_message_read(reply, "b", &hint);
	sd_bus_message_unref(reply);
	sd_bus_error_free(&error);
	if (rc < 0) {
		return 0;
	}
	if (hint == 0) {
		/* IdleHint=false needs no IdleSinceHintMonotonic lookup: the
		 * session is active, so idle time is zero and fetching the second
		 * property would only add a round trip. */
		*known = true;
		return 0;
	}

	{
		sd_bus_error since_error = SD_BUS_ERROR_NULL;

		reply = NULL;
		rc = sd_bus_get_property((sd_bus *)bus, "org.freedesktop.login1", path,
		                         "org.freedesktop.login1.Session", "IdleSinceHintMonotonic",
		                         &since_error, &reply, "t");
		sd_bus_error_free(&since_error);
		if (rc < 0) {
			return 0;
		}
	}
	{
		uint64_t        since = 0;
		struct timespec now;
		int64_t         now_us;

		rc = sd_bus_message_read(reply, "t", &since);
		sd_bus_message_unref(reply);
		if (rc < 0 || since == 0 || clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
			return 0;
		}
		now_us = (int64_t)now.tv_sec * INT64_C(1000000) +
		         (int64_t)now.tv_nsec / INT64_C(1000);
		*known = true;
		/* logind's monotonic clock and CLOCK_MONOTONIC can differ by a
		 * tick; clamp instead of reporting a huge unsigned-looking value. */
		*idle_us = (int64_t)since > now_us ? 0 : now_us - (int64_t)since;
	}
	return 0;
}

static const struct sessd_logind_ops real_logind_ops = {
	.get_sessions = real_get_sessions,
	.free_sessions = real_free_sessions,
	.get_user = real_get_user,
	.get_tty = real_get_tty,
	.get_service = real_get_service,
	.get_host = real_get_host,
	.get_leader = real_get_leader,
	.get_start_time = real_get_start_time,
	.get_idle = real_get_idle,
};

static int
name_owner_handler(sd_bus_message *message, void *userdata, sd_bus_error *ret_error)
{
	const char *name = NULL;
	const char *old_owner = NULL;
	const char *new_owner = NULL;

	(void)ret_error;
	if (sd_bus_message_read(message, "sss", &name, &old_owner, &new_owner) < 0) {
		return 0;
	}
	sessd_live_state_handle_name_owner_changed(userdata, name, old_owner, new_owner);
	return 0;
}

static int
real_bus_open(void **out)
{
	sd_bus *bus = NULL;
	int     rc;

	rc = sd_bus_default_system(&bus);
	if (rc < 0) {
		return rc;
	}
	*out = bus;
	return 0;
}

static int
real_bus_fd(void *bus)
{
	return sd_bus_get_fd((sd_bus *)bus);
}

static int
real_bus_get_events(void *bus)
{
	return sd_bus_get_events((sd_bus *)bus);
}

static int
real_bus_process(void *bus)
{
	int rc;

	while ((rc = sd_bus_process((sd_bus *)bus, NULL)) > 0) {
	}
	if (rc < 0) {
		return rc;
	}
	rc = sd_bus_flush((sd_bus *)bus);
	if (rc == -EAGAIN) {
		return 0;
	}
	return rc < 0 ? rc : 0;
}

static int
real_bus_match_name_owner(void *bus, void *userdata)
{
	return sd_bus_match_signal((sd_bus *)bus, NULL, "org.freedesktop.DBus",
	                           "/org/freedesktop/DBus", "org.freedesktop.DBus",
	                           "NameOwnerChanged", name_owner_handler, userdata);
}

static void
real_bus_close(void *bus)
{
	(void)sd_bus_flush_close_unref((sd_bus *)bus);
}

const struct sessd_live_state_ops sessd_live_state_systemd_ops = {
	.logind = &real_logind_ops,
	.bus_open = real_bus_open,
	.bus_fd = real_bus_fd,
	.bus_get_events = real_bus_get_events,
	.bus_process = real_bus_process,
	.bus_match_name_owner = real_bus_match_name_owner,
	.bus_close = real_bus_close,
};

#endif /* HAVE_SYSTEMD */
