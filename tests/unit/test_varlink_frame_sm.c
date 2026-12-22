/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * State-machine property tests for Varlink framing and last-reply handling.
 *
 * The server keeps its slot state opaque, so the machine below is observed
 * through the public API: client_fd()/client_events() give the externally
 * visible state, while the injectable io ops let a test mark the otherwise
 * invisible FRAME_READY / READING_PARTIAL transitions inside client_read().
 *
 * States:
 *   IDLE             - slot open, no full frame, no queued output (POLLIN only)
 *   READING_PARTIAL  - bytes buffered without a terminating NUL
 *   FRAME_READY      - a NUL-terminated frame has just been handed to drain
 *   OUTPUT_PENDING   - output_sent < output_length, POLLOUT advertised
 *   DRAINING         - server_drain() is finishing in-flight output
 *   CLOSING          - an error reply owns the slot until its last byte
 *   CLOSED           - client_fd() == -1
 */

#include "harness.h"

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <jansson.h>

#include "sessd/common.h"
#include "sessd/db.h"
#include "sessd/live_state.h"
#include "sessd/session.h"
#include "sessd/varlink.h"
#include "sessd/varlink_call.h"

enum sm_state {
	SM_IDLE = 0,
	SM_READING_PARTIAL,
	SM_FRAME_READY,
	SM_OUTPUT_PENDING,
	SM_DRAINING,
	SM_CLOSING,
	SM_CLOSED,
};

#define SM_HISTORY_MAX 128U

struct sm_ctx {
	enum sm_state history[SM_HISTORY_MAX];
	size_t        length;
};

struct fixture {
	char                         directory[SESSD_MAX_PATH_LEN];
	char                         socket_path[SESSD_MAX_PATH_LEN];
	struct sessd_db             *db;
	struct sessd_session_manager session;
	struct sessd_live_state     *live;
	struct sessd_varlink_server *server;
};

/* ------------------------------------------------------------------ fixture */

static void
set_path(char *destination, size_t size, const char *source)
{
	size_t length = strlen(source);

	if (length >= size) {
		length = size - 1U;
	}
	for (size_t index = 0U; index < length; ++index) {
		destination[index] = source[index];
	}
	destination[length] = '\0';
}

static int
fixture_init(struct fixture *fixture, const struct sessd_varlink_io_ops *ops)
{
	char   template[] = "/tmp/sessd-frame-sm-XXXXXX";
	char  *created;
	size_t length;

	*fixture = (struct fixture){ 0 };
	created = mkdtemp(template);
	ASSERT_TRUE(created != NULL);
	ASSERT_EQ_INT(chmod(created, 0755), 0);
	set_path(fixture->directory, sizeof(fixture->directory), created);
	set_path(fixture->socket_path, sizeof(fixture->socket_path), fixture->directory);
	length = strlen(fixture->socket_path);
	set_path(fixture->socket_path + length, sizeof(fixture->socket_path) - length, "/io.sessd");

	ASSERT_EQ_INT(sessd_db_open(":memory:", &fixture->db), 0);
	ASSERT_EQ_INT(sessd_session_init(&fixture->session, fixture->db,
	                                 SESSD_SESSION_DEFAULT_TIMEOUT_US),
	              0);
	ASSERT_EQ_INT(sessd_live_state_init(SESSD_LIVE_STATE_STANDALONE, fixture->db,
	                                    &fixture->session, NULL, &fixture->live),
	              0);
	ASSERT_EQ_INT(sessd_varlink_server_init_with_ops(&fixture->server, fixture->db,
	                                                 &fixture->session, fixture->live, NULL,
	                                                 fixture->socket_path, 10000, ops),
	              0);
	return 0;
}

static void
fixture_destroy(struct fixture *fixture)
{
	sessd_varlink_server_destroy(fixture->server);
	sessd_live_state_destroy(fixture->live);
	(void)sessd_db_close(fixture->db);
	(void)rmdir(fixture->directory);
}

/* ------------------------------------------------------------ state machine */

static void
sm_reset(struct sm_ctx *ctx)
{
	ctx->length = 0U;
}

static void
sm_record(struct sm_ctx *ctx, enum sm_state state)
{
	if (ctx->length < SM_HISTORY_MAX) {
		ctx->history[ctx->length] = state;
		ctx->length += 1U;
	}
}

static enum sm_state
sm_observable(const struct fixture *fixture)
{
	int fd;
	int events;

	fd = sessd_varlink_server_client_fd(fixture->server, 0U);
	if (fd < 0) {
		return SM_CLOSED;
	}
	events = sessd_varlink_server_client_events(fixture->server, 0U);
	if (((unsigned int)events & (unsigned int)POLLOUT) != 0U) {
		return SM_OUTPUT_PENDING;
	}
	return SM_IDLE;
}

static int
sm_expect(struct fixture *fixture, struct sm_ctx *ctx, enum sm_state expected, const char *label)
{
	enum sm_state actual = sm_observable(fixture);

	sm_record(ctx, actual);
	if (actual != expected) {
		char detail[192];
		int  written = snprintf(detail, sizeof(detail), "%s: expected state %d, saw %d",
		                        label, (int)expected, (int)actual);

		(void)written;
		harness_write_failure(__FILE__, __LINE__, detail);
		return 1;
	}
	return 0;
}

static int
sm_has(const struct sm_ctx *ctx, enum sm_state state)
{
	for (size_t index = 0U; index < ctx->length; ++index) {
		if (ctx->history[index] == state) {
			return 1;
		}
	}
	return 0;
}

/* -------------------------------------------------- injectable accept/read */

static int sp_server_fd = -1;
static int sp_client_fd = -1;
static int write_peer_fd = -1;

static int
fake_accept_socketpair(int listener_fd)
{
	(void)listener_fd;
	if (sp_server_fd >= 0) {
		int fd = sp_server_fd;

		sp_server_fd = -1;
		return fd;
	}
	errno = EAGAIN;
	return -1;
}

static int
socketpair_open(void)
{
	int fds[2];

	ASSERT_EQ_INT(socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);
	sp_server_fd = fds[0];
	sp_client_fd = fds[1];
	return 0;
}

static void
socketpair_close(void)
{
	if (sp_server_fd >= 0) {
		(void)close(sp_server_fd);
		sp_server_fd = -1;
	}
	if (sp_client_fd >= 0) {
		(void)close(sp_client_fd);
		sp_client_fd = -1;
	}
}

/* For the client-side tests the accepted fd is real and recorded, so the
 * scripted write can push bytes back to sessd_varlink_call(). */
static int
fake_accept_record(int listener_fd)
{
	int fd = accept(listener_fd, NULL, NULL);

	if (fd >= 0) {
		/* Ownership of this fd moves to the server slot. */
		write_peer_fd = fd;
	}
	return fd;
}

#define READ_SCRIPT_MAX 8U

struct read_chunk {
	const unsigned char *data;
	size_t               length;
};

static struct read_chunk rs_chunks[READ_SCRIPT_MAX];
static size_t            rs_count;
static size_t            rs_index;
static size_t            rs_offset;
static int               rs_exhausted_errno;
static size_t            rs_calls;
static size_t            rs_first_length;
static size_t            rs_max_length;
static size_t            rs_cap;
static bool              rs_check_cap;
static bool              rs_length_violation;
static bool              rs_one_byte_from_peer;
static struct sm_ctx    *rs_machine;

static void
rs_reset(struct sm_ctx *machine)
{
	for (size_t index = 0U; index < READ_SCRIPT_MAX; ++index) {
		rs_chunks[index].data = NULL;
		rs_chunks[index].length = 0U;
	}
	rs_count = 0U;
	rs_index = 0U;
	rs_offset = 0U;
	rs_exhausted_errno = EAGAIN;
	rs_calls = 0U;
	rs_first_length = 0U;
	rs_max_length = 0U;
	rs_cap = SESSD_MAX_MESSAGE_SIZE;
	rs_check_cap = false;
	rs_length_violation = false;
	rs_one_byte_from_peer = false;
	rs_machine = machine;
}

static void
rs_add(const char *data, size_t length)
{
	if (rs_count < READ_SCRIPT_MAX) {
		rs_chunks[rs_count].data = (const unsigned char *)data;
		rs_chunks[rs_count].length = length;
		rs_count += 1U;
	}
}

static ssize_t
scripted_read(int fd, void *buffer, size_t length)
{
	(void)fd;
	rs_calls += 1U;
	if (rs_calls == 1U) {
		rs_first_length = length;
	}
	if (length > rs_max_length) {
		rs_max_length = length;
	}
	if (rs_check_cap && length > rs_cap) {
		rs_length_violation = true;
	}

	if (rs_one_byte_from_peer) {
		if (write_peer_fd < 0) {
			errno = EAGAIN;
			return -1;
		}
		return read(write_peer_fd, buffer, length > 1U ? 1U : length);
	}

	while (rs_index < rs_count && rs_offset == rs_chunks[rs_index].length) {
		rs_index += 1U;
		rs_offset = 0U;
	}
	if (rs_index < rs_count) {
		size_t remaining = rs_chunks[rs_index].length - rs_offset;
		size_t take = length < remaining ? length : remaining;
		bool   has_nul = false;

		for (size_t index = 0U; index < take; ++index) {
			if (rs_chunks[rs_index].data[rs_offset + index] == '\0') {
				has_nul = true;
			}
		}
		if (rs_machine != NULL) {
			sm_record(rs_machine, has_nul ? SM_FRAME_READY : SM_READING_PARTIAL);
		}
		memcpy(buffer, rs_chunks[rs_index].data + rs_offset, take);
		rs_offset += take;
		return (ssize_t)take;
	}
	if (rs_exhausted_errno != 0) {
		errno = rs_exhausted_errno;
		return -1;
	}
	return 0;
}

/* ------------------------------------------------------ injectable write */
/*
 * W_FULL         - deliver everything.
 * W_10_EAGAIN    - first call 10 bytes, second EAGAIN, then everything.
 * W_7_EAGAIN     - first call 7 bytes, second EAGAIN, then everything.
 * W_ONE_EAGAIN   - one byte per call, alternating with EAGAIN.
 */
enum write_mode {
	W_FULL = 0,
	W_10_EAGAIN,
	W_7_EAGAIN,
	W_ONE_EAGAIN,
};

static struct {
	unsigned char   data[SESSD_MAX_RESPONSE_SIZE];
	size_t          length;
	size_t          nuls;
	size_t          calls;
	enum write_mode mode;
} wc;

static void
wc_reset(enum write_mode mode)
{
	wc.length = 0U;
	wc.nuls = 0U;
	wc.calls = 0U;
	wc.mode = mode;
}

static ssize_t
capture_write(int fd, const void *buffer, size_t length)
{
	size_t  take = length;
	ssize_t written;
	(void)fd;

	wc.calls += 1U;
	switch (wc.mode) {
	case W_10_EAGAIN:
		if (wc.calls == 1U) {
			take = length > 10U ? 10U : length;
		} else if (wc.calls == 2U) {
			errno = EAGAIN;
			return -1;
		}
		break;
	case W_7_EAGAIN:
		if (wc.calls == 1U) {
			take = length > 7U ? 7U : length;
		} else if (wc.calls == 2U) {
			errno = EAGAIN;
			return -1;
		}
		break;
	case W_ONE_EAGAIN:
		take = length > 1U ? 1U : length;
		if ((wc.calls % 2U) == 0U) {
			errno = EAGAIN;
			return -1;
		}
		break;
	case W_FULL:
	default:
		break;
	}

	if (write_peer_fd >= 0) {
		written = write(write_peer_fd, buffer, take);
		if (written < 0) {
			return written;
		}
		take = (size_t)written;
	}
	if (wc.length + take <= sizeof(wc.data)) {
		for (size_t index = 0U; index < take; ++index) {
			unsigned char byte = ((const unsigned char *)buffer)[index];

			wc.data[wc.length + index] = byte;
			if (byte == '\0') {
				wc.nuls += 1U;
			}
		}
		wc.length += take;
	}
	return (ssize_t)take;
}

/* ------------------------------------------------------------ validation */

static int
validate_capture(size_t expected_frames, const char *first_error_code)
{
	size_t segments = 0U;
	size_t start = 0U;

	ASSERT_EQ_INT(wc.nuls, expected_frames);
	for (size_t index = 0U; index < wc.length; ++index) {
		json_t *parsed;

		if (wc.data[index] != '\0') {
			continue;
		}
		parsed = json_loadb((const char *)wc.data + start, index - start, 0, NULL);
		ASSERT_TRUE(parsed != NULL);
		if (segments == 0U && first_error_code != NULL) {
			const char *code = json_string_value(json_object_get(parsed, "error"));

			ASSERT_TRUE(code != NULL);
			ASSERT_TRUE(strcmp(code, first_error_code) == 0);
		}
		json_decref(parsed);
		segments += 1U;
		start = index + 1U;
	}
	ASSERT_EQ_INT(segments, expected_frames);
	/* Every captured byte belongs to a complete NUL-terminated reply: no
	 * concatenation of two replies before the first NUL, no trailing tail. */
	ASSERT_EQ_INT(wc.length, start);
	return 0;
}

static const char getinfo_json[] = "{\"method\":\"org.varlink.service.GetInfo\"}";
static const char status_json[] = "{\"method\":\"io.sessd.Status\"}";

static int
setup_scripted_server(struct fixture *fixture, struct sm_ctx *machine)
{
	const struct sessd_varlink_io_ops ops = {
		.accept = fake_accept_socketpair,
		.read = scripted_read,
		.write = capture_write,
	};

	ASSERT_EQ_INT(socketpair_open(), 0);
	ASSERT_EQ_INT(fixture_init(fixture, &ops), 0);
	rs_reset(machine);
	ASSERT_EQ_INT(sessd_varlink_server_accept_all(fixture->server), 0);
	ASSERT_TRUE(sessd_varlink_server_client_fd(fixture->server, 0U) >= 0);
	return 0;
}

/* -------------------------------------------------------- T1: NUL framing */

static int
test_t1_nul_framing(void)
{
	static char    payload[512];
	struct fixture fixture;
	struct sm_ctx  machine;
	size_t         used = 0U;

	sm_reset(&machine);
	wc_reset(W_FULL);
	ASSERT_EQ_INT(setup_scripted_server(&fixture, &machine), 0);

	/* frame1 + NUL, a stray newline that is NOT a frame, then frame2 + NUL. */
	memcpy(payload + used, getinfo_json, sizeof(getinfo_json) - 1U);
	used += sizeof(getinfo_json) - 1U;
	payload[used++] = '\0';
	payload[used++] = '\n';
	memcpy(payload + used, status_json, sizeof(status_json) - 1U);
	used += sizeof(status_json) - 1U;
	payload[used++] = '\0';

	rs_add(payload, used);
	ASSERT_EQ_INT(sessd_varlink_server_handle_client(fixture.server, 0U, POLLIN), 0);
	ASSERT_EQ_INT(sm_expect(&fixture, &machine, SM_IDLE, "after two framed replies"), 0);
	ASSERT_TRUE(sm_has(&machine, SM_FRAME_READY) != 0);
	ASSERT_EQ_INT(validate_capture(2U, NULL), 0);
	fixture_destroy(&fixture);
	socketpair_close();

	/* A leading NUL is an empty frame: exactly one InvalidArgument. The
	 * trailing '\n' is a partial frame, not a second request. */
	sm_reset(&machine);
	wc_reset(W_FULL);
	ASSERT_EQ_INT(setup_scripted_server(&fixture, &machine), 0);
	payload[0] = '\0';
	payload[1] = '\n';
	rs_add(payload, 2U);
	ASSERT_EQ_INT(sessd_varlink_server_handle_client(fixture.server, 0U, POLLIN), 0);
	/* An error reply is queued like any other reply (no closing flag), so the
	 * slot stays open and reverts to POLLIN-only once the reply is flushed. */
	ASSERT_EQ_INT(sm_expect(&fixture, &machine, SM_IDLE, "after empty frame"), 0);
	ASSERT_EQ_INT(validate_capture(1U, "io.sessd.Error.InvalidArgument"), 0);
	fixture_destroy(&fixture);
	socketpair_close();
	return 0;
}

/* ---------------------------- T2: partial write then EOF / POLLHUP (A04/A44) */

static int
t2_eof_or_hup(bool use_hup)
{
	static char    payload[512];
	struct fixture fixture;
	struct sm_ctx  machine;
	size_t         length = sizeof(getinfo_json) - 1U;

	sm_reset(&machine);
	wc_reset(W_10_EAGAIN);
	ASSERT_EQ_INT(setup_scripted_server(&fixture, &machine), 0);
	memcpy(payload, getinfo_json, length);
	payload[length++] = '\0';
	rs_add(payload, length);

	/* First tick: the reply is queued but only 10 bytes fit. */
	ASSERT_EQ_INT(sessd_varlink_server_handle_client(fixture.server, 0U, POLLIN), 0);
	ASSERT_EQ_INT(sm_expect(&fixture, &machine, SM_OUTPUT_PENDING, "after 10-byte write"), 0);
	ASSERT_TRUE(sessd_varlink_server_client_fd(fixture.server, 0U) >= 0);
	ASSERT_TRUE(((unsigned int)sessd_varlink_server_client_events(fixture.server, 0U) &
	             (unsigned int)POLLOUT) != 0U);

	/* Second tick: EOF (read()==0) or POLLHUP. client_handle() flushes the
	 * pending reply before it observes the hangup, so the peer gets the whole
	 * JSON document and never a truncated one. rs_exhausted_errno == 0 makes
	 * the next scripted read return EOF. */
	if (!use_hup) {
		rs_exhausted_errno = 0;
	}
	ASSERT_EQ_INT(sessd_varlink_server_handle_client(fixture.server, 0U,
	                                                 use_hup ? (short)POLLHUP : (short)POLLIN),
	              0);
	ASSERT_EQ_INT(sm_expect(&fixture, &machine, SM_CLOSED, "after EOF/HUP"), 0);
	ASSERT_EQ_INT(validate_capture(1U, NULL), 0);
	fixture_destroy(&fixture);
	socketpair_close();
	return 0;
}

static int
test_t2_last_reply_on_eof_hup(void)
{
	ASSERT_EQ_INT(t2_eof_or_hup(false), 0);
	ASSERT_EQ_INT(t2_eof_or_hup(true), 0);
	return 0;
}

/* ------------------------------------------- T3: pipelined frames + partial */

static int
test_t3_pipeline_partial_write(void)
{
	static char    payload[512];
	struct fixture fixture;
	struct sm_ctx  machine;
	size_t         used = 0U;
	int            ticks;

	sm_reset(&machine);
	wc_reset(W_7_EAGAIN);
	ASSERT_EQ_INT(setup_scripted_server(&fixture, &machine), 0);

	memcpy(payload + used, getinfo_json, sizeof(getinfo_json) - 1U);
	used += sizeof(getinfo_json) - 1U;
	payload[used++] = '\0';
	memcpy(payload + used, status_json, sizeof(status_json) - 1U);
	used += sizeof(status_json) - 1U;
	payload[used++] = '\0';
	memcpy(payload + used, status_json, sizeof(status_json) - 1U);
	used += sizeof(status_json) - 1U;
	payload[used++] = '\0';
	rs_add(payload, used);

	ASSERT_EQ_INT(sessd_varlink_server_handle_client(fixture.server, 0U, POLLIN), 0);
	ASSERT_EQ_INT(sm_expect(&fixture, &machine, SM_OUTPUT_PENDING, "first pipelined reply"), 0);

	for (ticks = 0; ticks < 32 && wc.nuls < 3U; ++ticks) {
		ASSERT_EQ_INT(sessd_varlink_server_handle_client(fixture.server, 0U,
		                                                 (short)(POLLIN | POLLOUT)),
		              0);
	}
	ASSERT_TRUE(ticks < 32);
	ASSERT_EQ_INT(sm_expect(&fixture, &machine, SM_IDLE, "after all pipelined replies"), 0);
	ASSERT_EQ_INT(validate_capture(3U, NULL), 0);

	/* The concatenation is REPLY1\0REPLY2\0REPLY3\0 in request order. */
	{
		size_t start = 0U;
		size_t seen = 0U;

		for (size_t index = 0U; index < wc.length; ++index) {
			json_t *parsed;

			if (wc.data[index] != '\0') {
				continue;
			}
			parsed = json_loadb((const char *)wc.data + start, index - start, 0, NULL);
			ASSERT_TRUE(parsed != NULL);
			if (seen == 0U) {
				ASSERT_TRUE(strcmp(json_string_value(json_object_get(
							   json_object_get(parsed, "parameters"),
							   "product")),
				                   "sessd") == 0);
			} else {
				ASSERT_TRUE(json_object_get(json_object_get(parsed, "parameters"),
				                            "schema_version") != NULL);
			}
			json_decref(parsed);
			seen += 1U;
			start = index + 1U;
		}
		ASSERT_EQ_INT(seen, 3U);
	}
	fixture_destroy(&fixture);
	socketpair_close();
	return 0;
}

/* ------------------------------------------------ T4: 64 KiB buffer edges */

static unsigned char boundary_frame[SESSD_MAX_MESSAGE_SIZE];

static void
build_boundary_frame(bool terminate)
{
	static const char json[] = "{\"method\":\"org.varlink.service.GetInfo\"}";
	size_t            json_length = sizeof(json) - 1U;
	size_t            fill = terminate ? SESSD_MAX_MESSAGE_SIZE - 1U : SESSD_MAX_MESSAGE_SIZE;

	memcpy(boundary_frame, json, json_length);
	for (size_t index = json_length; index < fill; ++index) {
		boundary_frame[index] = ' ';
	}
	if (terminate) {
		boundary_frame[SESSD_MAX_MESSAGE_SIZE - 1U] = '\0';
	}
}

static int
test_t4_buffer_boundary(void)
{
	struct fixture fixture;
	struct sm_ctx  machine;

	/* 65536 bytes whose last byte is the frame NUL is a valid request. */
	sm_reset(&machine);
	wc_reset(W_FULL);
	ASSERT_EQ_INT(setup_scripted_server(&fixture, &machine), 0);
	build_boundary_frame(true);
	rs_add((const char *)boundary_frame, SESSD_MAX_MESSAGE_SIZE);
	rs_check_cap = true;
	rs_cap = SESSD_MAX_MESSAGE_SIZE;
	ASSERT_EQ_INT(sessd_varlink_server_handle_client(fixture.server, 0U, POLLIN), 0);
	ASSERT_EQ_INT(rs_first_length, SESSD_MAX_MESSAGE_SIZE);
	ASSERT_EQ_INT(rs_max_length, SESSD_MAX_MESSAGE_SIZE);
	ASSERT_TRUE(!rs_length_violation);
	ASSERT_EQ_INT(sm_expect(&fixture, &machine, SM_IDLE, "full frame at boundary"), 0);
	ASSERT_EQ_INT(validate_capture(1U, NULL), 0);
	fixture_destroy(&fixture);
	socketpair_close();

	/* 65536 bytes with no NUL exceeds the buffer: MessageTooLarge, and the
	 * server never asks read() for more bytes than the buffer can hold. */
	sm_reset(&machine);
	wc_reset(W_FULL);
	ASSERT_EQ_INT(setup_scripted_server(&fixture, &machine), 0);
	build_boundary_frame(false);
	rs_add((const char *)boundary_frame, SESSD_MAX_MESSAGE_SIZE);
	rs_check_cap = true;
	rs_cap = SESSD_MAX_MESSAGE_SIZE;
	ASSERT_EQ_INT(sessd_varlink_server_handle_client(fixture.server, 0U, POLLIN), 0);
	ASSERT_EQ_INT(rs_first_length, SESSD_MAX_MESSAGE_SIZE);
	ASSERT_EQ_INT(rs_max_length, SESSD_MAX_MESSAGE_SIZE);
	ASSERT_TRUE(!rs_length_violation);
	ASSERT_EQ_INT(rs_calls, 1U);
	ASSERT_EQ_INT(sm_expect(&fixture, &machine, SM_CLOSED, "oversized frame"), 0);
	ASSERT_EQ_INT(validate_capture(1U, "io.sessd.Error.MessageTooLarge"), 0);
	fixture_destroy(&fixture);
	socketpair_close();
	return 0;
}

/* ----------------------------------------- T5: real client call / call.c */

struct child_report {
	int rc;
	int product_ok;
	int saw_second;
};

static void
run_client_child(const struct fixture *fixture, int report_fd)
{
	struct child_report report = { .rc = -1, .product_ok = 0, .saw_second = 0 };
	json_t             *response = NULL;
	char               *error_text = NULL;

	report.rc = sessd_varlink_call(fixture->socket_path, "org.varlink.service.GetInfo", NULL,
	                               2000, SESSD_MAX_MESSAGE_SIZE, SESSD_MAX_RESPONSE_SIZE,
	                               SESSD_VARLINK_RETURN_OBJECT, &response, &error_text);
	if (report.rc == 0 && response != NULL) {
		json_t *parameters = json_object_get(response, "parameters");
		json_t *product = json_object_get(parameters, "product");

		if (json_is_string(product) && strcmp(json_string_value(product), "sessd") == 0) {
			report.product_ok = 1;
		}
		if (json_object_get(parameters, "schema_version") != NULL) {
			report.saw_second = 1;
		}
	}
	if (response != NULL) {
		json_decref(response);
	}
	free(error_text);
	ssize_t written = write(report_fd, &report, sizeof(report));

	(void)written;
	_exit(0);
}

static int
drive_server_until_child(struct fixture *fixture, pid_t child, int report_fd, int *status)
{
	int attempts;

	for (attempts = 0; attempts < 2000; ++attempts) {
		struct pollfd report_event = { .fd = report_fd, .events = POLLIN, .revents = 0 };

		/* Drive any queued output directly, and also give the public poll()
		 * wrapper a chance to process events the daemon would see. */
		if (sessd_varlink_server_client_fd(fixture->server, 0U) >= 0) {
			(void)sessd_varlink_server_handle_client(fixture->server, 0U,
			                                         (short)POLLOUT);
		}
		(void)sessd_varlink_server_poll(fixture->server, 0);
		if (poll(&report_event, 1, 2) > 0) {
			break;
		}
	}
	ASSERT_TRUE(attempts < 2000);
	ASSERT_EQ_INT(waitpid(child, status, 0), child);
	return 0;
}

static int
read_report(int fd, struct child_report *report)
{
	size_t  received = 0U;
	ssize_t count;

	while (received < sizeof(*report)) {
		count = read(fd, (unsigned char *)report + received, sizeof(*report) - received);
		if (count < 0) {
			if (errno == EINTR) {
				continue;
			}
			return 1;
		}
		if (count == 0) {
			return 1;
		}
		received += (size_t)count;
	}
	return 0;
}

/* The client's send_all() is exercised with the server reading one byte at a
 * time; receive_frame() is exercised with the server replying one byte at a
 * time and EAGAIN between every byte. */
static int
test_t5_partial_send_and_reply(void)
{
	const struct sessd_varlink_io_ops ops = {
		.accept = fake_accept_record,
		.read = scripted_read,
		.write = capture_write,
	};
	struct fixture      fixture;
	struct sm_ctx       machine;
	struct child_report report;
	int                 report_fd[2];
	int                 status = 0;
	pid_t               child;

	sm_reset(&machine);
	ASSERT_EQ_INT(fixture_init(&fixture, &ops), 0);
	rs_reset(&machine);
	rs_one_byte_from_peer = true;
	wc_reset(W_ONE_EAGAIN);
	/* The child closes its socket as soon as receive_frame() sees the first
	 * NUL. A later byte from the server must not SIGPIPE the test process. */
	ASSERT_TRUE(signal(SIGPIPE, SIG_IGN) != SIG_ERR);
	ASSERT_EQ_INT(pipe(report_fd), 0);

	child = fork();
	ASSERT_TRUE(child >= 0);
	if (child == 0) {
		(void)close(report_fd[0]);
		run_client_child(&fixture, report_fd[1]);
	}
	(void)close(report_fd[1]);
	drive_server_until_child(&fixture, child, report_fd[0], &status);
	ASSERT_EQ_INT(read_report(report_fd[0], &report), 0);
	(void)close(report_fd[0]);

	ASSERT_EQ_INT(report.rc, 0);
	ASSERT_EQ_INT(report.product_ok, 1);
	ASSERT_EQ_INT(wc.nuls, 1U);
	ASSERT_EQ_INT(validate_capture(1U, NULL), 0);
	fixture_destroy(&fixture);
	return 0;
}

/* Two complete frames in one read: the server answers both, but the client
 * receive_frame() returns at the first NUL, so the second reply is dropped
 * from the caller's point of view (characterization). */
static int
test_t5_two_frames_one_read(void)
{
	static char                       payload[512];
	const struct sessd_varlink_io_ops ops = {
		.accept = fake_accept_record,
		.read = scripted_read,
		.write = capture_write,
	};
	struct fixture      fixture;
	struct sm_ctx       machine;
	struct child_report report;
	size_t              used = 0U;
	int                 report_fd[2];
	int                 status = 0;
	pid_t               child;

	sm_reset(&machine);
	ASSERT_EQ_INT(fixture_init(&fixture, &ops), 0);
	rs_reset(&machine);
	wc_reset(W_FULL);
	memcpy(payload + used, getinfo_json, sizeof(getinfo_json) - 1U);
	used += sizeof(getinfo_json) - 1U;
	payload[used++] = '\0';
	memcpy(payload + used, status_json, sizeof(status_json) - 1U);
	used += sizeof(status_json) - 1U;
	payload[used++] = '\0';
	rs_add(payload, used);
	ASSERT_EQ_INT(pipe(report_fd), 0);

	child = fork();
	ASSERT_TRUE(child >= 0);
	if (child == 0) {
		(void)close(report_fd[0]);
		run_client_child(&fixture, report_fd[1]);
	}
	(void)close(report_fd[1]);
	drive_server_until_child(&fixture, child, report_fd[0], &status);
	ASSERT_EQ_INT(read_report(report_fd[0], &report), 0);
	(void)close(report_fd[0]);

	ASSERT_EQ_INT(report.rc, 0);
	ASSERT_EQ_INT(report.product_ok, 1);
	/* receive_frame() stops at the first NUL of the two replies. Whether the
	 * server manages to write the second reply before the peer closes is a
	 * scheduling detail; from the caller's point of view it is always lost. */
	ASSERT_EQ_INT(report.saw_second, 0);
	ASSERT_TRUE(wc.nuls >= 1U);
	ASSERT_EQ_INT(validate_capture(wc.nuls, NULL), 0);
	fixture_destroy(&fixture);
	return 0;
}

static const struct sessd_test_case cases[] = {
	RUN_TEST(test_t1_nul_framing),
	RUN_TEST(test_t2_last_reply_on_eof_hup),
	RUN_TEST(test_t3_pipeline_partial_write),
	RUN_TEST(test_t4_buffer_boundary),
	RUN_TEST(test_t5_partial_send_and_reply),
	RUN_TEST(test_t5_two_frames_one_read),
};

TEST_MAIN(cases)
