/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include <errno.h>
#include <poll.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <jansson.h>

#include "sessd/common.h"
#include "sessd/db.h"
#include "sessd/live_state.h"
#include "sessd/session.h"
#include "sessd/varlink.h"

#include "fuzz_common.h"

/*
 * Drive the real Varlink server framing through its injectable I/O surface.
 * The fuzz input becomes the bytes a client wrote; the ops below meter them
 * back to client_read() (one byte, a pseudo-random chunk, or all at once) and
 * capture every byte the server writes. accept() hands out one end of a UNIX
 * socketpair so SO_PEERCRED succeeds, exactly as it does for a real peer.
 *
 * The invariants are the framing contract from varlink_server.c:
 *   - the number of NUL bytes delivered to write() equals the number of full
 *     frames the server dispatched (one reply per frame, in order);
 *   - every reply is a complete, valid JSON object (no concatenated frames);
 *   - a bare "\0\n" produces no frame for the newline bytes;
 *   - a 65536-byte frame whose last byte is NUL is dispatched;
 *   - 65536 bytes without a NUL produce MessageTooLarge;
 *   - POLLHUP with pending output still flushes the reply;
 *   - a partial write never splices two replies into one frame.
 *
 * The write op returns cycle mode (1, 2, 3, ... bytes per call) to exercise
 * partial writes. It captures only bytes the server actually advances past;
 * bytes from a rejected slice are not counted, so a splice shows up as a
 * mismatched NUL count and a malformed JSON frame rather than as a duplicate.
 */
#define FUZZ_MAX_INPUT ((size_t)SESSD_MAX_MESSAGE_SIZE + 1U)

struct fuzz_state {
	/* Input bytes and the read cursor. */
	const uint8_t *input;
	size_t         input_size;
	size_t         input_pos;
	/* Metering modes. */
	unsigned read_mode;  /* 0 = 1 byte, 1 = random chunk, 2 = all */
	unsigned write_mode; /* 0 = full, 1 = cycle, 2 = EAGAIN once */
	unsigned read_end;   /* 0 = EAGAIN at end, 1 = EOF at end */
	bool     eagain_used;
	uint32_t rng;
	/* Captured output: a byte stream of NUL-terminated reply frames. */
	unsigned char output[SESSD_MAX_RESPONSE_SIZE];
	size_t        output_length;
	/* Number of NUL bytes delivered to write() = frames dispatched. */
	size_t nuls_delivered;
	/* accept() bookkeeping: first call returns the socket, rest EAGAIN. */
	unsigned accept_calls;
	int      client_fd; /* handed to the server, owned by its slot */
	int      peer_fd;   /* harness-owned */
};

static struct fuzz_state fuzz;

/* No process-wide descriptors survive an iteration: run_input() closes both
 * socketpair ends. libFuzzer still requires an init entry point. */
static void
fuzz_cleanup_stub(void)
{
}

/* xorshift32: deterministic, no libc PRNG state shared with the fuzzer. */
static uint32_t
fuzz_next_random(struct fuzz_state *state)
{
	uint32_t value = state->rng;

	value ^= value << 13U;
	value ^= value >> 17U;
	value ^= value << 5U;
	state->rng = value;
	return value;
}

static int
fuzz_accept(int listener_fd)
{
	(void)listener_fd;
	fuzz.accept_calls += 1U;
	if (fuzz.accept_calls == 1U) {
		return fuzz.client_fd;
	}
	errno = EAGAIN;
	return -1;
}

static ssize_t
fuzz_read(int fd, void *buffer, size_t length)
{
	size_t remaining;
	size_t chunk;

	(void)fd;
	remaining = fuzz.input_size - fuzz.input_pos;
	if (remaining == 0U) {
		if (fuzz.read_end != 0U) {
			/* Natural EOF: client_read() drains complete frames then closes. */
			return 0;
		}
		/* EAGAIN: client_read() drains frames but leaves the slot open, so
		 * teardown is driven explicitly through POLLHUP below. */
		errno = EAGAIN;
		return -1;
	}
	switch (fuzz.read_mode) {
	case 0:
		chunk = 1U;
		break;
	case 1:
		chunk = (fuzz_next_random(&fuzz) % 17U) + 1U;
		break;
	default:
		chunk = remaining;
		break;
	}
	if (chunk > remaining) {
		chunk = remaining;
	}
	if (chunk > length) {
		chunk = length;
	}
	memcpy(buffer, fuzz.input + fuzz.input_pos, chunk);
	fuzz.input_pos += chunk;
	return (ssize_t)chunk;
}

/*
 * A partial write returns a short count but the server retries from the same
 * offset with a fresh slice starting at output_sent. Capture only the bytes
 * actually delivered (the first `count` bytes), so the stream stays a faithful
 * record of what a peer would read; a splice would corrupt a JSON frame and
 * fail validate_output(), while a lost reply would fail the NUL count.
 */
static ssize_t
fuzz_write(int fd, const void *buffer, size_t length)
{
	const unsigned char *bytes = buffer;
	size_t               available = sizeof(fuzz.output) - fuzz.output_length;
	size_t               count = length;

	(void)fd;
	if (length == 0U) {
		return 0;
	}
	if (length > available) {
		abort();
	}
	if (fuzz.write_mode == 2U && !fuzz.eagain_used) {
		fuzz.eagain_used = true;
		errno = EAGAIN;
		return -1;
	}
	if (fuzz.write_mode == 1U && length > 1U) {
		count = (fuzz.accept_calls % 3U) + 1U;
		if (count > length) {
			count = length;
		}
	}
	memcpy(fuzz.output + fuzz.output_length, bytes, count);
	for (size_t index = 0; index < count; ++index) {
		if (bytes[index] == '\0') {
			fuzz.nuls_delivered += 1U;
		}
	}
	fuzz.output_length += count;
	return (ssize_t)count;
}

static const struct sessd_varlink_io_ops fuzz_io_ops = {
	.accept = fuzz_accept,
	.read = fuzz_read,
	.write = fuzz_write,
};

/*
 * Model the number of replies the server must produce. Every NUL-terminated
 * segment (including an empty one) is processed and answered, while a run of
 * SESSD_MAX_MESSAGE_SIZE bytes without a NUL overflows the input buffer and
 * produces exactly one MessageTooLarge reply before the server stops.
 */
static size_t
expected_frames(const uint8_t *data, size_t size)
{
	size_t run = 0;
	size_t frames = 0;

	for (size_t index = 0; index < size; ++index) {
		if (data[index] == '\0') {
			frames += 1U;
			run = 0;
			continue;
		}
		run += 1U;
		if (run >= (size_t)SESSD_MAX_MESSAGE_SIZE) {
			frames += 1U;
			return frames;
		}
	}
	return frames;
}

/*
 * Validate the captured stream: every NUL-terminated segment must be a valid
 * JSON object. Two replies spliced together by a bad partial write would fail
 * json_loadb and abort here. A trailing unterminated segment means a reply was
 * lost, which is also a framing bug.
 */
static size_t
validate_output(const struct fuzz_state *state)
{
	size_t start = 0;
	size_t frames = 0;

	for (size_t index = 0; index < state->output_length; ++index) {
		json_error_t error;
		json_t      *document;

		if (state->output[index] != '\0') {
			continue;
		}
		document =
			json_loadb((const char *)state->output + start, index - start, 0, &error);
		if (document == NULL || !json_is_object(document)) {
			abort();
		}
		json_decref(document);
		frames += 1U;
		start = index + 1U;
	}
	if (start != state->output_length) {
		abort();
	}
	return frames;
}

static bool
output_contains(const struct fuzz_state *state, const char *needle)
{
	size_t needle_length = strlen(needle);

	if (needle_length == 0U || needle_length > state->output_length) {
		return false;
	}
	for (size_t index = 0; index + needle_length <= state->output_length; ++index) {
		if (memcmp(state->output + index, needle, needle_length) == 0) {
			return true;
		}
	}
	return false;
}

/*
 * One full drive of the server: reset the state, install the dependencies,
 * accept the fake client, feed the bytes, pump POLLOUT to stability, inject
 * POLLHUP, and check the reply stream against the model.
 */
static void
run_input(const uint8_t *data, size_t size, unsigned read_mode, unsigned write_mode,
          unsigned read_end, size_t expected, const char *expected_error)
{
	struct sessd_db             *db = NULL;
	struct sessd_session_manager session;
	struct sessd_live_state     *live = NULL;
	struct sessd_varlink_server *server = NULL;
	char                         socket_path[SESSD_MAX_PATH_LEN];
	size_t                       length;
	size_t                       frames_seen;
	int                          socket_fds[2];
	int                          rc;

	memset(&fuzz, 0, sizeof(fuzz));
	fuzz.input = data;
	fuzz.input_size = size;
	fuzz.read_mode = read_mode;
	fuzz.write_mode = write_mode;
	fuzz.read_end = read_end;
	fuzz.rng = (uint32_t)read_mode | ((uint32_t)write_mode << 8U) |
	           ((uint32_t)read_end << 16U) | UINT32_C(0xA5A50000);
	fuzz.client_fd = -1;
	fuzz.peer_fd = -1;
	/* client_read()'s EOF path closes the slot immediately after draining; a
	 * reply produced by the final frame still flushes inside the read, so no
	 * output is lost there. Pending-output teardown is exercised by POLLHUP. */
	if (read_end != 0U) {
		fuzz.write_mode = 0U;
	}

	if (sessd_db_open(":memory:", &db) != 0) {
		abort();
	}
	if (sessd_session_init(&session, db, SESSD_SESSION_DEFAULT_TIMEOUT_US) != 0) {
		abort();
	}
	if (sessd_live_state_init(SESSD_LIVE_STATE_STANDALONE, db, &session, NULL, &live) != 0) {
		abort();
	}

	/* Per-process socket path: parallel libFuzzer jobs must not collide. */
	length = (size_t)snprintf(socket_path, sizeof(socket_path),
	                          "/tmp/sessd-fuzz-framing-%ld/io.sessd", (long)getpid());
	if (length >= sizeof(socket_path)) {
		abort();
	}
	if (sessd_varlink_server_init_with_ops(&server, db, &session, live, NULL, socket_path,
	                                       SESSD_CLIENT_IDLE_TIMEOUT_MS, &fuzz_io_ops) != 0) {
		abort();
	}

	/* One accepted socketpair end is enough for slot 0. SO_PEERCRED on a
	 * UNIX socketpair returns this process's credentials, so accept_all()
	 * keeps the slot. */
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, socket_fds) != 0) {
		abort();
	}
	fuzz.client_fd = socket_fds[0];
	fuzz.peer_fd = socket_fds[1];
	if (sessd_varlink_server_accept_all(server) != 0) {
		(void)close(socket_fds[0]);
		abort();
	}
	/* The slot now owns the accepted descriptor. */
	fuzz.client_fd = -1;
	if (sessd_varlink_server_client_fd(server, 0) < 0) {
		abort();
	}

	/* POLLIN drives client_read(); POLLOUT drives client_flush() for any reply
	 * a partial/EAGAIN write left queued. Repeat until the output stops
	 * growing, so a late frame cannot be missed. */
	rc = sessd_varlink_server_handle_client(server, 0, POLLIN);
	if (rc != 0) {
		abort();
	}
	for (unsigned pass = 0U; pass < 64U; ++pass) {
		size_t before = fuzz.output_length;

		rc = sessd_varlink_server_handle_client(server, 0, POLLOUT);
		if (rc != 0) {
			abort();
		}
		if (fuzz.output_length == before) {
			break;
		}
	}

	/* HUP: the server flushes pending output before closing the slot. */
	rc = sessd_varlink_server_handle_client(server, 0, POLLHUP);
	if (rc != 0) {
		abort();
	}

	frames_seen = validate_output(&fuzz);
	if (frames_seen != expected || fuzz.nuls_delivered != expected) {
		abort();
	}
	if (expected_error != NULL && !output_contains(&fuzz, expected_error)) {
		abort();
	}

	if (fuzz.peer_fd >= 0) {
		(void)close(fuzz.peer_fd);
		fuzz.peer_fd = -1;
	}
	sessd_varlink_server_destroy(server);
	sessd_live_state_destroy(live);
	(void)sessd_db_close(db);
}

int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
	static unsigned char full_frame[SESSD_MAX_MESSAGE_SIZE];
	static unsigned char oversized[SESSD_MAX_MESSAGE_SIZE];
	static unsigned char bare_nul[2] = { '\0', '\n' };
	static const char    request[] = "{\"method\":\"org.varlink.service.GetInfo\"}";
	const size_t         request_length = sizeof(request) - 1U;

	(void)argc;
	(void)argv;
	fuzz.peer_fd = -1;
	if (atexit(fuzz_cleanup_stub) != 0) {
		return 1;
	}

	/* Deterministic boundary probes, so these invariants are checked even
	 * when the fuzzer never generates a 64 KiB input itself. A frame whose
	 * last byte is NUL fits exactly and must be dispatched; the same number
	 * of bytes without a NUL must be refused with MessageTooLarge. A bare
	 * "\0\n" must produce exactly one reply (for the NUL frame), not two. */
	for (size_t index = 0; index < request_length; ++index) {
		full_frame[index] = (unsigned char)request[index];
	}
	for (size_t index = request_length; index + 1U < sizeof(full_frame); ++index) {
		full_frame[index] = ' ';
	}
	full_frame[sizeof(full_frame) - 1U] = '\0';
	memset(oversized, 'a', sizeof(oversized));

	run_input(full_frame, sizeof(full_frame), 2U, 0U, 0U, 1U, NULL);
	run_input(oversized, sizeof(oversized), 2U, 0U, 0U, 1U, "MessageTooLarge");
	run_input(bare_nul, sizeof(bare_nul), 2U, 0U, 0U, 1U, NULL);
	return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size > FUZZ_MAX_INPUT || size < 3U) {
		return 0;
	}

	/* Metering modes are folded out of the first three bytes so the fuzzer
	 * explores chunking, partial writes, and both end-of-stream conditions
	 * together with the raw frame bytes. */
	run_input(data, size, data[0] % 3U, data[1] % 3U, data[2] & 1U, expected_frames(data, size),
	          NULL);
	return 0;
}
