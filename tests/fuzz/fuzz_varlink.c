/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include <stdint.h>
#include <stdlib.h>

#include <jansson.h>

#include "sessd/db.h"
#include "sessd/live_state.h"
#include "sessd/session.h"
#include "sessd/varlink.h"

#include "../../src/varlink/varlink_dispatch.h"

#include "fuzz_common.h"

#define FUZZ_MAX_INPUT ((size_t)SESSD_MAX_MESSAGE_SIZE)

static struct sessd_db             *fuzz_db;
static struct sessd_session_manager fuzz_session;
static struct sessd_live_state     *fuzz_live;

static void
fuzz_cleanup(void)
{
	sessd_live_state_destroy(fuzz_live);
	(void)sessd_db_close(fuzz_db);
}

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
	(void)argc;
	(void)argv;
	if (sessd_db_open(":memory:", &fuzz_db) != 0) {
		return 1;
	}
	if (sessd_session_init(&fuzz_session, fuzz_db, INT64_C(300) * INT64_C(1000000)) != 0) {
		return 1;
	}
	if (sessd_live_state_init(SESSD_LIVE_STATE_STANDALONE, fuzz_db, &fuzz_session, NULL,
	                          &fuzz_live) != 0) {
		return 1;
	}
	if (atexit(fuzz_cleanup) != 0) {
		return 1;
	}
	return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	json_error_t error;
	json_t      *request;
	json_t      *response;
	size_t       frame_length = 0;

	if (size > FUZZ_MAX_INPUT) {
		return 0;
	}

	/* The server frames Varlink with NUL and stops at the first one. Mirror
	 * that, or json_loadb() eat bytes the daemon parser never see: a crash
	 * found in that area is a fake bug and waste a whole night of triage.
	 * Its framing is not decoration here, it decides which bytes reach the
	 * parser, so the harness must stop at the same NUL the daemon does. */
	while (frame_length < size && data[frame_length] != '\0') {
		frame_length += 1U;
	}
	request = json_loadb((const char *)data, frame_length, JSON_REJECT_DUPLICATES, &error);
	/* Duplicate keys are refused on purpose: the server use the same flag,
	 * so accepting them here would hide a disagreement between harness and
	 * daemon. A malformed frame is a normal outcome, not a harness failure;
	 * only a NULL response from dispatch is a real bug (see below). */
	if (request == NULL) {
		response = sessd_varlink_error("io.sessd.Error.InvalidArgument", "invalid JSON");
		json_decref(response);
		return 0;
	}

	response =
		sessd_varlink_dispatch(fuzz_db, &fuzz_session, fuzz_live, NULL, 0, 0, -1, request);
	json_decref(request);
	/* NULL means OOM or a missing error envelope, not a caught exception. The
	 * daemon has a fallback here, so dispatch must always return a response;
	 * a quiet early return would hide that contract from the fuzzer. */
	if (response == NULL) {
		abort();
	}
	json_decref(response);

	return 0;
}
