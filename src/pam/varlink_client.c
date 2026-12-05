/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "pam_internal.h"

#include <errno.h>

#include "sessd/varlink.h"
#include "sessd/varlink_call.h"

int
sessd_varlink_client_call(const char *socket_path, int timeout_ms, const char *method,
                          json_t *parameters, json_t **response_out)
{
	int rc;

	rc = sessd_varlink_call(socket_path, method, parameters, timeout_ms, SESSD_MAX_MESSAGE_SIZE,
	                        SESSD_MAX_MESSAGE_SIZE, SESSD_VARLINK_RETURN_OBJECT, response_out,
	                        NULL);
	/* The shared client reports an overlong socket path as -ENAMETOOLONG, but
	 * PAM callers only expect "invalid argument" for a bad config value. If
	 * this mapping disappear, a single path typo leaks an errno the PAM layer
	 * does not recognise and the failure is logged like a transport error. */
	if (rc == -ENAMETOOLONG) {
		return -EINVAL;
	}
	return rc;
}
