/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#ifndef SESSD_PAM_INTERNAL_H
#define SESSD_PAM_INTERNAL_H

#include <jansson.h>

/**
 * sessd_varlink_client_call() - one NUL-framed Varlink call with a deadline.
 *
 * NUL framing is used instead of newline framing because Varlink messages are
 * JSON: a newline can legally appear inside a string, which would split one
 * call into two broken frames. The single deadline covers connect, write and
 * read together, so a stalled daemon cannot hold a PAM conversation open
 * forever; <=0 falls back to a short 500 ms budget.
 *
 * @param socket_path borrowed UNIX socket path.
 * @param timeout_ms total connect/write/read deadline; <=0 selects 500 ms.
 * @param method borrowed fully-qualified method name.
 * @param parameters borrowed request object; NULL means an empty object.
 * @param response_out receives a new JSON object owned by the caller on
 *        success; set to NULL on failure.
 *
 * @return 0 on a transport success (the response may still be an error
 *         object), negative errno on connect/timeout/frame failure.
 */
int sessd_varlink_client_call(const char *socket_path, int timeout_ms, const char *method,
                              json_t *parameters, json_t **response_out);

#endif /* SESSD_PAM_INTERNAL_H */
