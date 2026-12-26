/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/*
 * Spool replay on daemon startup. Lives in src/ because it is daemon code,
 * not PAM module code. It uses sessd_spool_* from pam/spool.c, which is
 * compiled into both archives by design (ADR-0007): the writer and the
 * reader must agree on the on-disk format or queued logins are lost.
 */

#include "sessd/spool_replay.h"

#include <errno.h>
#include <stdio.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>

#include "sessd/common.h"
#include "sessd/db.h"
#include "sessd/log.h"
#include "sessd/session.h"
#include "sessd/spool.h"
#include "sessd/util_time.h"

/**
 * struct daemon_replay_ctx - daemon-side spool replay context.
 *
 * session is borrowed from main() and must outlive the replay pass.
 */
struct daemon_replay_ctx {
	struct sessd_session_manager *session;
};

static enum sessd_spool_result
daemon_dispatch(void *ctx, const struct sessd_spool_event *event)
{
	struct daemon_replay_ctx *replay = ctx;
	int64_t                   now_us = 0;
	int                       rc;

	if (event->kind == SESSD_SPOOL_LOGIN_CONFIRMED) {
		struct sessd_login_request  request = { 0 };
		struct sessd_login_response response = { 0 };

		request.event_id = event->event_id;
		request.user = event->user;
		request.tty = event->tty;
		request.host = event->host;
		request.service = event->service;
		request.source_ip = event->source_ip;
		request.container = event->container;
		/* A replay has no live peer. Storing the recorded PID would let a
		 * later netlink exit for an unrelated process with a reused PID
		 * close this session. */
		request.peer_pidfd = -1;
		rc = sessd_session_login_confirmed_at(replay->session, &request,
		                                      event->timestamp_us, &response);
		if (rc == 0) {
			return SESSD_SPOOL_SUCCESS;
		}
		/* The parser already bounds future timestamps. A wall-clock step
		 * backwards between parsing and dispatch makes timestamp_us future
		 * relative to the session layer: keep the event, never delete it. */
		if (rc == -EINVAL && sessd_time_now_us(&now_us) == 0 &&
		    event->timestamp_us > now_us + SESSD_SPOOL_MAX_FUTURE_SKEW_US) {
			return SESSD_SPOOL_TRANSIENT_OTHER;
		}
		if (rc == -EINVAL) {
			return SESSD_SPOOL_PERMANENT;
		}
		return SESSD_SPOOL_TRANSIENT_OTHER;
	}

	if (event->kind == SESSD_SPOOL_LOGIN_FAILED) {
		struct sessd_login_request  request = { 0 };
		struct sessd_login_response response = { 0 };

		request.event_id = event->event_id;
		request.user = event->user;
		request.tty = event->tty;
		request.host = event->host;
		request.service = event->service;
		request.source_ip = event->source_ip;
		request.container = event->container;
		request.peer_pidfd = -1;
		rc = sessd_session_login_failed(replay->session, &request, event->timestamp_us,
		                                &response);
		if (rc == 0) {
			return SESSD_SPOOL_SUCCESS;
		}
		/* session.c:385 rejects timestamps > now + 60s with -EINVAL. That is
		 * transient clock skew, not a malformed event. */
		if (rc == -EINVAL && sessd_time_now_us(&now_us) == 0 &&
		    event->timestamp_us > now_us + SESSD_SPOOL_MAX_FUTURE_SKEW_US) {
			return SESSD_SPOOL_TRANSIENT_OTHER;
		}
		if (rc == -EINVAL) {
			return SESSD_SPOOL_PERMANENT;
		}
		return SESSD_SPOOL_TRANSIENT_OTHER;
	}

	/* An offline logout may carry the login event_id instead of the DB
	 * session_id; resolve it by event_id rather than matching user/tty, which
	 * could close an unrelated concurrent login. */
	if (event->session_id[0] == '\0') {
		struct sessd_event_lookup_t lookup;

		if (event->login_event_id[0] != '\0' &&
		    (sessd_db_event_find_by_event_id(replay->session->db, event->login_event_id,
		                                     &lookup) == 0 ||
		     sessd_db_event_find_by_session_id(replay->session->db, event->login_event_id,
		                                       &lookup) == 0) &&
		    lookup.session_id[0] != '\0') {
			return sessd_session_logout(replay->session, lookup.session_id,
			                            event->timestamp_us) == 0
				       ? SESSD_SPOOL_SUCCESS
				       : SESSD_SPOOL_TRANSIENT_OTHER;
		}
		return SESSD_SPOOL_PERMANENT;
	}
	rc = sessd_session_logout(replay->session, event->session_id, event->timestamp_us);
	if (rc == 0) {
		return SESSD_SPOOL_SUCCESS;
	}
	/* A logout whose session_id is a login event_id (the PAM convention for
	 * logouts without a DB session id) cannot be resolved by
	 * sessd_session_logout(), which looks up session_id only. Resolve the
	 * event_id to the DB session_id on a subsequent pass. */
	{
		struct sessd_event_lookup_t lookup;

		if (sessd_db_event_find_by_event_id(replay->session->db, event->session_id,
		                                    &lookup) == 0 &&
		    lookup.session_id[0] != '\0') {
			rc = sessd_session_logout(replay->session, lookup.session_id, 0);
			if (rc == 0) {
				return SESSD_SPOOL_SUCCESS;
			}
			return SESSD_SPOOL_TRANSIENT_OTHER;
		}
	}
	/* -ENOENT means the session is not in the DB yet. A logout can precede
	 * its login in UUIDv7 order; keep it for a later pass so the login can
	 * be applied first instead of losing the logout permanently. */
	if (rc == -ENOENT) {
		return SESSD_SPOOL_TRANSIENT_OTHER;
	}
	return SESSD_SPOOL_TRANSIENT_OTHER;
}

int
sessd_daemon_spool_replay(struct sessd_db *db, struct sessd_session_manager *session,
                          const char *spool_dir)
{
	struct sessd_spool              spool;
	struct sessd_spool_replay_stats stats = { 0 };
	struct daemon_replay_ctx        replay = { .session = session };
	int64_t                         now_us = 0;
	int                             rc;

	if (db == NULL || session == NULL || session->db != db || spool_dir == NULL) {
		return -EINVAL;
	}
	rc = sessd_spool_init(&spool, spool_dir);
	if (rc == -ENOENT || rc == -ENOTDIR) {
		return 0;
	}
	if (rc != 0) {
		return rc;
	}
	rc = sessd_spool_replay(&spool, daemon_dispatch, &replay, &stats);
	if (rc != 0) {
		return rc;
	}
	if (stats.kept > 0 || stats.truncated) {
		sessd_log_warn("spool replay incomplete: processed=%zu removed=%zu kept=%zu%s\n",
		               stats.processed, stats.removed, stats.kept,
		               stats.truncated ? " (truncated)" : "");
	} else if (stats.processed > 0) {
		sessd_log_info("spool replay: processed=%zu removed=%zu kept=%zu\n",
		               stats.processed, stats.removed, stats.kept);
	}
	if (sessd_time_now_us(&now_us) == 0) {
		rc = sessd_spool_cleanup(&spool, now_us, NULL);
		if (rc != 0) {
			sessd_log_warn("spool cleanup failed: %s\n", strerror(-rc));
		}
	}
	return 0;
}
