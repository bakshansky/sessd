/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#ifndef SESSD_VARLINK_CALL_H
#define SESSD_VARLINK_CALL_H

#include <stddef.h>

#include <jansson.h>

/**
 * enum sessd_varlink_error_mode - how a Varlink error response is returned.
 *
 * RETURN_OBJECT returns the parsed error object to the caller and reports
 * success. PAM uses this because it classifies the error code itself.
 * RETURN_ERROR converts the error to a malloc'ed description and returns
 * -EIO. The CLI clients use this so they can print one error string.
 */
enum sessd_varlink_error_mode {
	SESSD_VARLINK_RETURN_OBJECT = 0,
	SESSD_VARLINK_RETURN_ERROR = 1,
};

/**
 * sessd_varlink_call() - one NUL-framed Varlink call with a total deadline.
 *
 * @param socket_path borrowed UNIX socket path.
 * @param method borrowed fully-qualified method name.
 * @param parameters borrowed request object; NULL means an empty object.
 * @param timeout_ms total connect/write/read budget for the whole call;
 *        <=0 selects 500 ms. This is a per-call deadline, not a per-operation
 *        SO_RCVTIMEO: a CLI client must not hang for 15 s on a slow daemon.
 * @param max_request maximum request frame including the NUL; larger requests
 *        fail with -EMSGSIZE before connecting.
 * @param max_response maximum response frame; a reply without a NUL inside
 *        this bound fails with -EMSGSIZE.
 * @param mode how an `error` response is reported (see the enum).
 * @param out_response receives a new JSON object owned by the caller on
 *        success; set to NULL on failure.
 * @param out_error optional; in RETURN_ERROR mode receives a malloc'ed
 *        "code: detail" string owned by the caller. Not touched in
 *        RETURN_OBJECT mode.
 *
 * @return 0 on a completed call, -EIO for a Varlink error in RETURN_ERROR
 *         mode, -EPROTO for malformed JSON in RETURN_ERROR mode, -EIO for
 *         malformed JSON in RETURN_OBJECT mode, or another negative errno for
 *         a transport failure.
 */
int sessd_varlink_call(const char *socket_path, const char *method, json_t *parameters,
                       int timeout_ms, size_t max_request, size_t max_response,
                       enum sessd_varlink_error_mode mode, json_t **out_response, char **out_error);

#endif /* SESSD_VARLINK_CALL_H */
