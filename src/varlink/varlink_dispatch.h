/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#ifndef SESSD_VARLINK_DISPATCH_H
#define SESSD_VARLINK_DISPATCH_H

#include <jansson.h>
#include <sys/types.h>

#include "sessd/db.h"
#include "sessd/session.h"

struct sessd_live_state;
struct sessd_pid_monitor;

/**
 * sessd_varlink_dispatch() - dispatch one parsed Varlink request.
 *
 * This is the single door for every request. Root-only methods are gated by
 * the UID the kernel placed in SO_PEERCRED, not by a field the client writes,
 * so a local caller cannot claim root just by putting it in the JSON. Inbound
 * text fields are scrubbed here, at the boundary, rather then in each handler:
 * the same strings go into the database and are read back by CLI tools, so
 * cleaning only on output would leave escapes sitting in the rows. A request
 * without a "parameters" object receives an empty one, so handlers can call
 * json_object_get() without a NULL check on every single field.
 *
 * @param db history database.
 * @param session session manager.
 * @param live_state live session view.
 * @param monitor pidfd monitor for binding confirmed sessions, or NULL.
 * @param uid peer UID from SO_PEERCRED, this one decides root-only access.
 * @param peer_pid_log peer PID from SO_PEERCRED (host namespace), log-only.
 * @param peer_pidfd peer pidfd from SO_PEERPIDFD, or -1 when unavailable;
 *                   used to bind a live session to the peer process instance.
 * @param request parsed request object; its "parameters" member may be filled in.
 *
 * @return a new JSON response object; caller decrefs it. Returns NULL only
 *         when even the error object cannot be allocated; the server maps that
 *         to a best-effort Internal error, since some reply still has to go out.
 */
json_t *sessd_varlink_dispatch(struct sessd_db *db, struct sessd_session_manager *session,
                               struct sessd_live_state  *live_state,
                               struct sessd_pid_monitor *monitor, uid_t uid, pid_t peer_pid_log,
                               int peer_pidfd, json_t *request);

/**
 * sessd_varlink_error() - build a Varlink error response.
 *
 * The code goes in "error" and the human readable text in "parameters".
 * Keeping detail separate lets clients match on the stable code even when we
 * reword the message. Returns NULL if an allocation fails, so callers must be
 * ready to fall back to a best-effort Internal error.
 */
json_t *sessd_varlink_error(const char *code, const char *detail);

/**
 * sessd_varlink_interface_description() - io.sessd interface text.
 *
 * The IDL is compiled into the binary, so this pointer stays valid for the
 * whole process lifetime and must not be freed by the caller. Do not build the
 * description on the fly, `varlink --interface` clients compare it literally.
 */
const char *sessd_varlink_interface_description(void);

/**
 * sessd_varlink_service_description() - org.varlink.service interface text.
 *
 * This is the standard Varlink service interface, kept as its own constant so
 * GetInterfaceDescription can serve it next to our own io.sessd IDL. Like the
 * io.sessd text it is static storage, the caller only borrow pointer.
 */
const char *sessd_varlink_service_description(void);

#endif /* SESSD_VARLINK_DISPATCH_H */
