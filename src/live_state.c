/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "sessd/live_state.h"

#include <errno.h>
#include <poll.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "sessd/common.h"
#include "sessd/db.h"
#include "sessd/log.h"
#include "sessd/session.h"
#include "sessd/util_string.h"

/**
 * struct sessd_live_state - selected live-state adapter and its counters.
 *
 * db and session are borrowed from main() and must outlive the object, since
 * freeing them here would use after free in the caller. ops points at the
 * built-in or injected adapter; bus is the adapter-owned opaque pointer.
 * logind_healthy is latched false after a logind outage and only a new owner
 * clears it, so Status() cannot flap on a single failed bus call. pam_count
 * and logind_count are the last list sizes for Status(). Single-threaded.
 */
struct sessd_live_state {
	enum sessd_live_state_mode         mode;
	struct sessd_db                   *db;
	struct sessd_session_manager      *session;
	const struct sessd_live_state_ops *ops;
	void                              *bus;
	bool                               logind_healthy;
	size_t                             pam_count;
	size_t                             logind_count;
	size_t                             container_count;
};

#ifdef HAVE_SYSTEMD
extern const struct sessd_live_state_ops sessd_live_state_systemd_ops;
#endif

static const char *
sessd_live_state_mode_name(enum sessd_live_state_mode mode)
{
	return mode == SESSD_LIVE_STATE_SYSTEMD ? "systemd" : "standalone";
}

const struct sessd_live_state_ops *
sessd_live_state_default_ops(void)
{
#ifdef HAVE_SYSTEMD
	return &sessd_live_state_systemd_ops;
#else
	return NULL;
#endif
}

static int
grow_sessions(struct sessd_live_session **sessions, size_t *capacity, size_t needed)
{
	size_t                     new_capacity;
	struct sessd_live_session *grown;

	if (needed <= *capacity) {
		return 0;
	}
	new_capacity = *capacity == 0U ? 8U : *capacity * 2U;
	while (new_capacity < needed) {
		new_capacity *= 2U;
	}
	grown = (struct sessd_live_session *)realloc((void *)*sessions,
	                                             new_capacity * sizeof(*grown));
	if (grown == NULL) {
		return -ENOMEM;
	}
	*sessions = grown;
	*capacity = new_capacity;
	return 0;
}

static const char *
text_or_empty(const char *value)
{
	return value == NULL ? "" : value;
}

static int
copy_pam_session(struct sessd_live_session *target, const struct sessd_session_t *source)
{
	*target = (struct sessd_live_session){ 0 };
	if (sessd_strlcpy(target->session_id, sizeof(target->session_id), source->session_id) !=
	            0 ||
	    sessd_strlcpy(target->event_id, sizeof(target->event_id), source->event_id) != 0 ||
	    sessd_strlcpy(target->user, sizeof(target->user), source->user) != 0 ||
	    sessd_strlcpy(target->tty, sizeof(target->tty), source->tty) != 0 ||
	    sessd_strlcpy(target->host, sizeof(target->host), source->host) != 0 ||
	    sessd_strlcpy(target->service, sizeof(target->service), source->service) != 0 ||
	    sessd_strlcpy(target->container, sizeof(target->container), source->container) != 0) {
		return -EINVAL;
	}
	target->login_us = source->login_us;
	target->pid = source->pid;
	target->source = SESSD_LIVE_SOURCE_PAM;
	return 0;
}

static bool
same_session(const struct sessd_live_session *pam, const char *user, const char *tty, pid_t pid)
{
	/* logind reports an unset Tty as ENODATA, which real_get_tty() maps to
	 * "". Treat both NULL and "" as an unknown tty so a PAM row with the
	 * same (user, pid) is still deduplicated; two known ttys must match. */
	return pam->pid == pid && strcmp(pam->user, user) == 0 &&
	       (tty == NULL || tty[0] == '\0' || pam->tty[0] == '\0' || strcmp(pam->tty, tty) == 0);
}

static int
collect_pam(struct sessd_live_state *live, struct sessd_live_session **sessions, size_t *count,
            size_t *capacity)
{
	struct sessd_session_t *rows = NULL;
	size_t                  row_count = 0;
	int                     rc;

	rc = sessd_db_session_list_active(live->db, &rows, &row_count);
	if (rc != 0) {
		return rc;
	}
	live->container_count = 0;
	for (size_t index = 0; index < row_count; ++index) {
		rc = grow_sessions(sessions, capacity, *count + 1U);
		if (rc != 0) {
			sessd_db_sessions_free(rows);
			return rc;
		}
		rc = copy_pam_session(&(*sessions)[*count], &rows[index]);
		if (rc != 0) {
			sessd_db_sessions_free(rows);
			return rc;
		}
		if (rows[index].container[0] != '\0') {
			live->container_count += 1U;
		}
		*count += 1U;
	}
	sessd_db_sessions_free(rows);
	live->pam_count = *count;
	return 0;
}

struct logind_info {
	char   *user;
	char   *tty;
	char   *service;
	char   *host;
	pid_t   leader;
	int64_t start_us;
	int64_t idle_us;
	bool    idle_known;
};

static void
free_logind_info(struct logind_info *info)
{
	free(info->user);
	free(info->tty);
	free(info->service);
	free(info->host);
	*info = (struct logind_info){ 0 };
}

static bool
fetch_sessions(struct sessd_live_state *live, char ***out_ids)
{
	int rc;

	*out_ids = NULL;
	if (live->ops == NULL || live->ops->logind == NULL) {
		return false;
	}
	rc = live->ops->logind->get_sessions(out_ids);
	if (rc < 0) {
		if (rc == -ENOTSUP) {
			sessd_log_warn("logind not supported: %s\n", strerror(-rc));
		} else {
			sessd_log_warn("logind unavailable: %s\n", strerror(-rc));
		}
		return false;
	}
	live->logind_healthy = true;
	return true;
}

static int
fetch_session_info(struct sessd_live_state *live, const char *id, struct logind_info *info)
{
	*info = (struct logind_info){ 0 };
	if (live->ops->logind->get_user(id, &info->user) != 0 ||
	    live->ops->logind->get_tty(id, &info->tty) != 0 ||
	    live->ops->logind->get_service(id, &info->service) != 0 ||
	    live->ops->logind->get_host(id, &info->host) != 0 ||
	    live->ops->logind->get_leader(id, &info->leader) != 0) {
		return -ENODATA;
	}
	if (live->ops->logind->get_start_time != NULL) {
		(void)live->ops->logind->get_start_time(id, &info->start_us);
	}
	if (live->ops->logind->get_idle != NULL && live->bus != NULL) {
		(void)live->ops->logind->get_idle(live->bus, id, &info->idle_known, &info->idle_us);
	}
	return 0;
}

static bool
dedup_with_pam(struct sessd_live_session *sessions, size_t count, const struct logind_info *info)
{
	for (size_t index = 0; index < count; ++index) {
		if (sessions[index].source != SESSD_LIVE_SOURCE_PAM ||
		    !same_session(&sessions[index], info->user, info->tty, info->leader)) {
			continue;
		}
		if (info->idle_known) {
			sessions[index].idle_known = true;
			sessions[index].idle_us = info->idle_us;
		}
		return true;
	}
	return false;
}

static int
build_session_list(struct sessd_live_state *live, struct sessd_live_session **sessions,
                   size_t *count, size_t *capacity, const struct logind_info *info)
{
	struct sessd_live_session *target;
	int                        rc = grow_sessions(sessions, capacity, *count + 1U);

	if (rc != 0) {
		return rc;
	}
	target = &(*sessions)[*count];
	*target = (struct sessd_live_session){ 0 };
	if (sessd_strlcpy(target->user, sizeof(target->user), text_or_empty(info->user)) != 0 ||
	    sessd_strlcpy(target->tty, sizeof(target->tty), text_or_empty(info->tty)) != 0 ||
	    sessd_strlcpy(target->service, sizeof(target->service), text_or_empty(info->service)) !=
	            0 ||
	    sessd_strlcpy(target->host, sizeof(target->host), text_or_empty(info->host)) != 0) {
		return -EINVAL;
	}
	target->source = SESSD_LIVE_SOURCE_LOGIND;
	target->pid = info->leader;
	target->login_us = info->start_us;
	if (info->idle_known) {
		target->idle_known = true;
		target->idle_us = info->idle_us;
	}
	*count += 1U;
	live->logind_count += 1U;
	return 0;
}

static int
collect_logind(struct sessd_live_state *live, struct sessd_live_session **sessions, size_t *count,
               size_t *capacity)
{
	char **ids = NULL;
	bool   was_healthy = live->logind_healthy;
	int    rc;

	live->logind_healthy = false;
	live->logind_count = 0;
	if (live->ops == NULL || live->ops->logind == NULL) {
		return 0;
	}
	if (live->ops->bus_fd != NULL) {
		int fd = live->ops->bus_fd(live->bus);

		if (fd < 0) {
			if (was_healthy) {
				sessd_log_warn("live-state: logind bus unavailable: %s\n",
				               strerror(-fd));
			}
			return 0;
		}
	}
	if (!fetch_sessions(live, &ids) || ids == NULL) {
		return 0;
	}
	for (size_t index = 0; ids[index] != NULL; ++index) {
		struct logind_info info;

		if (fetch_session_info(live, ids[index], &info) != 0) {
			free_logind_info(&info);
			continue;
		}
		if (!dedup_with_pam(*sessions, *count, &info)) {
			rc = build_session_list(live, sessions, count, capacity, &info);
			if (rc != 0) {
				free_logind_info(&info);
				live->ops->logind->free_sessions(ids);
				return rc;
			}
		}
		free_logind_info(&info);
	}
	live->ops->logind->free_sessions(ids);
	return 0;
}

int
sessd_live_state_init(enum sessd_live_state_mode mode, struct sessd_db *db,
                      struct sessd_session_manager *session, const struct sessd_live_state_ops *ops,
                      struct sessd_live_state **out)
{
	struct sessd_live_state *live;
	int                      rc;

	if (db == NULL || session == NULL || out == NULL) {
		return -EINVAL;
	}
	*out = NULL;
	live = calloc(1, sizeof(*live));
	if (live == NULL) {
		return -ENOMEM;
	}
	live->db = db;
	live->session = session;
	live->mode = mode;
	live->ops = ops == NULL ? sessd_live_state_default_ops() : ops;

	if (mode == SESSD_LIVE_STATE_STANDALONE) {
		live->mode = SESSD_LIVE_STATE_STANDALONE;
		*out = live;
		return 0;
	}
	if (live->ops == NULL) {
		if (mode == SESSD_LIVE_STATE_SYSTEMD) {
			free(live);
			return -ENOTSUP;
		}
		sessd_log_warn("live-state: systemd support is not built, using standalone\n");
		live->mode = SESSD_LIVE_STATE_STANDALONE;
		*out = live;
		return 0;
	}
	rc = live->ops->bus_open(&live->bus);
	if (rc != 0) {
		if (mode == SESSD_LIVE_STATE_SYSTEMD) {
			sessd_log_error("live-state: cannot open system bus: %s\n", strerror(-rc));
			free(live);
			return rc;
		}
		sessd_log_warn("live-state: systemd unavailable (%s), using standalone\n",
		               strerror(-rc));
		live->mode = SESSD_LIVE_STATE_STANDALONE;
		*out = live;
		return 0;
	}
	live->mode = SESSD_LIVE_STATE_SYSTEMD;
	live->logind_healthy = true;
	if (live->ops->bus_match_name_owner != NULL) {
		rc = live->ops->bus_match_name_owner(live->bus, live);
		if (rc != 0) {
			sessd_log_warn("live-state: cannot subscribe to NameOwnerChanged: %s\n",
			               strerror(-rc));
		}
	}
	/* Flush the queued match request and let sd-bus settle its poll mask;
	 * without this, the first bus_fd()/bus_events() pair can report no events
	 * even though logind is already up, and live sessions look empty. */
	if (live->ops->bus_process != NULL) {
		rc = live->ops->bus_process(live->bus);
		if (rc != 0) {
			sessd_log_warn("live-state: cannot initialize bus processing: %s\n",
			               strerror(-rc));
		}
	}
	*out = live;
	return 0;
}

void
sessd_live_state_destroy(struct sessd_live_state *live)
{
	if (live == NULL) {
		return;
	}
	if (live->bus != NULL && live->ops != NULL && live->ops->bus_close != NULL) {
		live->ops->bus_close(live->bus);
	}
	free(live);
}

int
sessd_live_state_list_active(struct sessd_live_state *live, struct sessd_live_session **out,
                             size_t *out_count)
{
	struct sessd_live_session *sessions = NULL;
	size_t                     count = 0;
	size_t                     capacity = 0;
	int                        rc;

	if (live == NULL || out == NULL || out_count == NULL) {
		return -EINVAL;
	}
	*out = NULL;
	*out_count = 0;
	rc = collect_pam(live, &sessions, &count, &capacity);
	if (rc != 0) {
		free((void *)sessions);
		return rc;
	}
	if (live->mode == SESSD_LIVE_STATE_SYSTEMD) {
		rc = collect_logind(live, &sessions, &count, &capacity);
		if (rc != 0) {
			free((void *)sessions);
			return rc;
		}
	} else {
		live->logind_healthy = false;
		live->logind_count = 0;
	}
	*out = sessions;
	*out_count = count;
	return 0;
}

void
sessd_live_sessions_free(struct sessd_live_session *sessions)
{
	free((void *)sessions);
}

const char *
sessd_live_state_mode(const struct sessd_live_state *live)
{
	if (live == NULL) {
		return "unknown";
	}
	return sessd_live_state_mode_name(live->mode);
}

int
sessd_live_state_status(struct sessd_live_state *live, struct sessd_live_state_status *out)
{
	struct sessd_live_session *sessions = NULL;
	size_t                     count = 0;
	int                        rc;

	if (live == NULL || out == NULL) {
		return -EINVAL;
	}
	rc = sessd_live_state_list_active(live, &sessions, &count);
	sessd_live_sessions_free(sessions);
	if (rc != 0) {
		return rc;
	}
	out->mode = sessd_live_state_mode_name(live->mode);
	out->logind_healthy = live->logind_healthy;
	out->active_sessions_pam = live->pam_count;
	out->active_sessions_logind = live->logind_count;
	out->active_sessions_container = live->container_count;
	return 0;
}

int
sessd_live_state_bus_fd(const struct sessd_live_state *live)
{
	if (live == NULL || live->mode != SESSD_LIVE_STATE_SYSTEMD || live->ops == NULL ||
	    live->ops->bus_fd == NULL) {
		return -1;
	}
	return live->ops->bus_fd(live->bus);
}

int
sessd_live_state_bus_events(const struct sessd_live_state *live)
{
	if (live == NULL || live->mode != SESSD_LIVE_STATE_SYSTEMD || live->ops == NULL ||
	    live->ops->bus_get_events == NULL) {
		return -1;
	}
	return live->ops->bus_get_events(live->bus);
}

int
sessd_live_state_process_events(struct sessd_live_state *live, int revents)
{
	if (live == NULL) {
		return -EINVAL;
	}
	if (revents == 0) {
		return 0;
	}
	return sessd_live_state_process(live);
}

int
sessd_live_state_process(struct sessd_live_state *live)
{
	if (live == NULL || live->mode != SESSD_LIVE_STATE_SYSTEMD || live->ops == NULL ||
	    live->ops->bus_process == NULL) {
		return 0;
	}
	return live->ops->bus_process(live->bus);
}

void
sessd_live_state_handle_name_owner_changed(struct sessd_live_state *live, const char *name,
                                           const char *old_owner, const char *new_owner)
{
	if (live == NULL || name == NULL || strcmp(name, "org.freedesktop.login1") != 0) {
		return;
	}
	if (new_owner == NULL || new_owner[0] == '\0') {
		live->logind_healthy = false;
		sessd_log_info("live-state: logind disappeared\n");
	} else if (old_owner == NULL || old_owner[0] == '\0' || strcmp(old_owner, new_owner) != 0) {
		/* A direct owner switch means logind restarted under a new bus
		 * name owner; report the new owner as appeared. */
		live->logind_healthy = true;
		sessd_log_info("live-state: logind appeared\n");
	}
}
