/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#ifndef SESSD_LIVE_STATE_H
#define SESSD_LIVE_STATE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "sessd/common.h"
#include "sessd/config.h"
#include "sessd/db.h"
#include "sessd/session.h"

/**
 * enum sessd_live_source - origin of a live session row.
 *
 * NONE is the zero value. PAM rows come from the history database and have a
 * sessd UUIDv7 id. LOGIND rows come from logind, have logind ids such as "c1",
 * and are never written to the database.
 */
enum sessd_live_source {
	SESSD_LIVE_SOURCE_NONE = 0,
	SESSD_LIVE_SOURCE_PAM = 1,
	SESSD_LIVE_SOURCE_LOGIND = 2,
};

/**
 * struct sessd_live_session - merged PAM/logind row for Who.
 *
 * Allocated by sessd_live_state_list_active() and freed with
 * sessd_live_sessions_free(). Strings are fixed NUL-terminated buffers owned
 * by the array element; empty means absent. login_us is the original login
 * time. idle_us is only meaningful when idle_known is true; standalone mode
 * cannot know idle time and sets idle_known=false. pid is the session leader
 * from logind or the recorded PAM pid. source distinguishes a persisted PAM
 * row from a logind-only row.
 */
struct sessd_live_session {
	char                   session_id[SESSD_UUID_STR_LEN];
	char                   event_id[SESSD_UUID_STR_LEN];
	char                   user[SESSD_MAX_USER_LEN];
	char                   tty[SESSD_MAX_TTY_LEN];
	char                   host[SESSD_MAX_HOST_LEN];
	char                   service[SESSD_MAX_SERVICE_LEN];
	char                   container[SESSD_MAX_CONTAINER_LEN];
	int64_t                login_us;
	int64_t                idle_us;
	bool                   idle_known;
	pid_t                  pid;
	enum sessd_live_source source;
};

/**
 * struct sessd_logind_ops - injectable logind query surface.
 *
 * The systemd implementation uses sd_get_sessions()/sd_session_get_*();
 * tests provide fixed strings and errors. get_sessions() returns a negative
 * errno on failure and a non-negative session count on success, matching
 * sd_get_sessions(). The returned array is owned by the operations table and
 * released with free_sessions(); the other getters return caller-owned
 * malloc'ed strings in *out.
 */
struct sessd_logind_ops {
	int (*get_sessions)(char ***out);
	void (*free_sessions)(char **sessions);
	int (*get_user)(const char *session, char **out);
	int (*get_tty)(const char *session, char **out);
	int (*get_service)(const char *session, char **out);
	int (*get_host)(const char *session, char **out);
	int (*get_leader)(const char *session, pid_t *out);
	int (*get_start_time)(const char *session, int64_t *out_us);
	int (*get_idle)(void *bus, const char *session, bool *known, int64_t *idle_us);
};

/**
 * struct sessd_live_state_ops - injectable bus/logind surface.
 *
 * The production adapter uses sd-bus and the logind functions; tests provide
 * fakes. logind is a borrowed callback table and must outlive the live-state
 * object; NULL selects the built-in adapter. bus_open/bus_close own the opaque
 * bus pointer. The bus_fd, bus_get_events, bus_process, and
 * bus_match_name_owner callbacks operate on that pointer and must not be mixed
 * across adapters. A NULL ops argument to sessd_live_state_init() selects the
 * built-in adapter.
 */
struct sessd_live_state_ops {
	const struct sessd_logind_ops *logind;
	int (*bus_open)(void **bus);
	int (*bus_fd)(void *bus);
	int (*bus_get_events)(void *bus);
	int (*bus_process)(void *bus);
	int (*bus_match_name_owner)(void *bus, void *userdata);
	void (*bus_close)(void *bus);
};

/**
 * struct sessd_live_state_status - health counters for Status().
 *
 * mode points at a static string ("standalone" or "systemd") borrowed from the
 * live-state object. logind_healthy is false after a logind outage even when
 * PAM rows are still served. active_sessions_pam counts persisted PAM rows;
 * active_sessions_logind counts logind-only rows after deduplication.
 */
struct sessd_live_state_status {
	const char *mode;
	bool        logind_healthy;
	size_t      active_sessions_pam;
	size_t      active_sessions_logind;
	size_t      active_sessions_container;
};

/**
 * struct sessd_live_state - opaque selected live-state adapter.
 *
 * Created by sessd_live_state_init() and released with
 * sessd_live_state_destroy(). It borrows db and session and owns only the bus
 * adapter state.
 */
struct sessd_live_state;

/**
 * sessd_live_state_default_ops() - built-in adapter for the current build.
 *
 * Returns the systemd adapter when HAVE_SYSTEMD is set, otherwise NULL so
 * standalone mode is used. The returned vtable is static and never free.
 *
 * @return a static vtable, or NULL when systemd support is not compiled in.
 */
const struct sessd_live_state_ops *sessd_live_state_default_ops(void);

/**
 * sessd_live_state_init() - select the live-state mode at startup.
 * @param mode AUTO, SYSTEMD, or STANDALONE.
 * @param db borrowed database handle.
 * @param session borrowed session manager.
 * @param ops optional test/systemd operations; NULL selects the built-in adapter.
 * @param out receives the new live-state object; set to NULL on failure. The
 *        caller releases it with sessd_live_state_destroy().
 *
 * AUTO falls back to standalone with a warning when systemd/logind cannot be
 * opened. SYSTEMD is fatal on failure. There is no runtime mode switching.
 *
 * @return 0 on success, -EINVAL for invalid arguments, -ENOTSUP when systemd
 *         is requested but not built, another negative errno when the selected
 *         mode cannot start.
 */
int sessd_live_state_init(enum sessd_live_state_mode mode, struct sessd_db *db,
                          struct sessd_session_manager      *session,
                          const struct sessd_live_state_ops *ops, struct sessd_live_state **out);

/**
 * sessd_live_state_destroy() - close the bus and free the adapter state.
 * @param live object from sessd_live_state_init(); NULL is a no-op.
 *
 * Does not free the borrowed db, session, or shadow pointers.
 */
void sessd_live_state_destroy(struct sessd_live_state *live);

/**
 * sessd_live_state_list_active() - PAM sessions plus deduplicated logind rows.
 *
 * Standalone reads sessd_db_session_list_active(). Systemd queries logind,
 * keeps PAM rows, and appends logind-only sessions. Caller frees with
 * sessd_live_sessions_free().
 *
 * @param live initialized live-state object.
 * @param out receives a newly allocated array; may be NULL when count is 0.
 * @param out_count receives the element count.
 *
 * @return 0 on success, -EINVAL for invalid arguments, another negative errno
 *         on a database failure. A logind query failure is not fatal: PAM
 *         rows are returned and logind_healthy is false.
 */
int sessd_live_state_list_active(struct sessd_live_state *live, struct sessd_live_session **out,
                                 size_t *out_count);

/**
 * sessd_live_sessions_free() - free a live-session array.
 *
 * Pairs with sessd_live_state_list_active(); NULL is a no-op.
 *
 * @param sessions array returned by sessd_live_state_list_active().
 */
void sessd_live_sessions_free(struct sessd_live_session *sessions);

/**
 * sessd_live_state_status() - mode, health, and session counters.
 *
 * @param live initialized live-state object.
 * @param out receives the counters.
 *
 * @return 0 on success, -EINVAL for invalid arguments, another negative errno
 *         when the active-session list cannot be read.
 */
int sessd_live_state_status(struct sessd_live_state *live, struct sessd_live_state_status *out);

/**
 * sessd_live_state_mode() - mode name without touching the database.
 *
 * @param live live-state object, or NULL.
 *
 * @return a static "standalone"/"systemd" string, or "unknown" for NULL.
 */
const char *sessd_live_state_mode(const struct sessd_live_state *live);

/**
 * sessd_live_state_bus_fd() - sd_bus descriptor.
 *
 * @param live live-state object, or NULL.
 *
 * @return the descriptor, or -1 when no systemd bus is active.
 */
int sessd_live_state_bus_fd(const struct sessd_live_state *live);

/**
 * sessd_live_state_bus_events() - poll events requested by sd_bus.
 *
 * @param live live-state object, or NULL.
 *
 * @return a poll(2) mask, or -1 when no bus is active.
 */
int sessd_live_state_bus_events(const struct sessd_live_state *live);

/**
 * sessd_live_state_process_events() - process the bus for poll revents.
 *
 * Any of the bus events, POLLHUP, or POLLERR trigger sd_bus_process().
 *
 * @param live live-state object.
 * @param revents poll(2) revents mask.
 *
 * @return 0 on success (including no events), -EINVAL for NULL, or the
 *         adapter's bus-process error.
 */
int sessd_live_state_process_events(struct sessd_live_state *live, int revents);

/**
 * sessd_live_state_process() - process pending sd_bus messages and flush.
 *
 * @param live live-state object.
 *
 * @return 0 when no systemd bus is active or the bus processed no error, or
 *         the adapter's bus-process error.
 */
int sessd_live_state_process(struct sessd_live_state *live);

/**
 * sessd_live_state_handle_name_owner_changed() - NameOwnerChanged hook.
 *
 * Exposed for tests; the sd_bus handler calls it.
 *
 * @param live live-state object; NULL is ignored.
 * @param name changed bus name; only org.freedesktop.login1 is relevant.
 * @param old_owner previous owner, or NULL when the name appeared.
 * @param new_owner new owner, or NULL when the name disappeared.
 */
void sessd_live_state_handle_name_owner_changed(struct sessd_live_state *live, const char *name,
                                                const char *old_owner, const char *new_owner);

#endif /* SESSD_LIVE_STATE_H */
