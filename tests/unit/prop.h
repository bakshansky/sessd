/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#ifndef SESSD_TEST_PROP_H
#define SESSD_TEST_PROP_H

/**
 * prop.h - small property-based test framework for the sessd state machine.
 *
 * Everything here is declaration or static inline. A test includes this header,
 * calls prop_case_run() with a seed, an operation count and a transform mask,
 * and gets a deterministic replay of a fixed operation vocabulary against a
 * fresh in-memory database.
 *
 * The framework deliberately observes the system through its public read
 * models (sessd_db_event_counts(), sessd_db_event_find_by_event_id(),
 * sessd_db_session_list_active()). It never opens sqlite directly. A storage
 * bug that changes a row therefore shows up as a projection difference, not
 * as an assertion inside the framework.
 *
 * Clock handling: generated requests carry explicit microsecond timestamps
 * anchored on sessd_time_now_us() at generation time, and clock shifts stay
 * inside the window the Varlink dispatcher accepts (one day past, 60 s
 * future). This keeps the harness free of clock_gettime() linker wraps while
 * still exercising reordering and skew. Only in-memory databases are used, so
 * a case never touches the daemon's real history file.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>

#include <jansson.h>

#include "sessd/common.h"
#include "sessd/db.h"
#include "sessd/live_state.h"
#include "sessd/session.h"
#include "sessd/util_time.h"

#include "../../src/varlink/varlink_dispatch.h"

#include "harness.h"

#define PROP_DIFF_SIZE ((size_t)1024)
#define PROP_CORPUS_DIR "/tmp/sessd-scratch"

/** prop_rng - xorshift64* state; zero seeds are mapped to a fixed constant. */
struct prop_rng {
	uint64_t state;
};

static inline void
prop_rng_init(struct prop_rng *rng, uint64_t seed)
{
	rng->state = seed == 0U ? UINT64_C(0x9e3779b97f4a7c15) : seed;
}

static inline uint64_t
prop_rng_u64(struct prop_rng *rng)
{
	uint64_t x = rng->state;

	x ^= x >> 12U;
	x ^= x << 25U;
	x ^= x >> 27U;
	rng->state = x;
	return x * UINT64_C(2685821657736338717);
}

static inline uint32_t
prop_rng_u32(struct prop_rng *rng)
{
	return (uint32_t)(prop_rng_u64(rng) >> 32U);
}

/**
 * prop_rng_i64() - inclusive uniform draw in [lo, hi].
 *
 * The span is computed in unsigned arithmetic so a range crossing zero cannot
 * overflow; callers only use small ranges, so the final narrowing is safe.
 */
static inline int64_t
prop_rng_i64(struct prop_rng *rng, int64_t lo, int64_t hi)
{
	uint64_t span;

	if (lo >= hi) {
		return lo;
	}
	span = (uint64_t)hi - (uint64_t)lo + 1U;
	return lo + (int64_t)(prop_rng_u64(rng) % span);
}

enum prop_op_kind {
	PROP_OP_LOGIN = 0,
	PROP_OP_LOGIN_CONFIRMED,
	PROP_OP_LOGIN_FAILED,
	PROP_OP_CONFIRM,
	PROP_OP_LOGOUT,
	PROP_OP_WHO,
	PROP_OP_LAST,
	PROP_OP_STATUS,
	PROP_OP_KIND_COUNT,
};

/** prop_xf_t - composable trace transforms; pass OR-ed flags to prop_case_run(). */
typedef uint32_t prop_xf_t;

#define PROP_XF_NONE ((prop_xf_t)0U)
#define PROP_XF_PERMUTE ((prop_xf_t)1U)
#define PROP_XF_INJECT_ERROR ((prop_xf_t)2U)
#define PROP_XF_SHIFT_CLOCK ((prop_xf_t)4U)
#define PROP_XF_DUPLICATE ((prop_xf_t)8U)
#define PROP_XF_ALL                                                                                \
	((prop_xf_t)(PROP_XF_PERMUTE | PROP_XF_INJECT_ERROR | PROP_XF_SHIFT_CLOCK |                \
	             PROP_XF_DUPLICATE))

/**
 * struct prop_op - one deterministic Varlink call.
 *
 * request is the parsed request object handed to sessd_varlink_dispatch().
 * Confirm/Logout start with an empty session_id; prop_run() fills it from the
 * session id observed for the op's event_id, because the daemon generates
 * UUIDv7 ids at insert time and the generator cannot know them.
 */
struct prop_op {
	enum prop_op_kind kind;
	char              event_id[SESSD_UUID_STR_LEN];
	char              user[SESSD_MAX_USER_LEN];
	int64_t           timestamp_us;
	uid_t             uid;
	pid_t             peer_pid;
	json_t           *request;
};

/**
 * struct prop_trace - generated (and possibly transformed) operation sequence.
 *
 * fail_at is an operation index (-1 disables injection). clock_shift_us is a
 * deterministic shift already folded into every explicit request timestamp.
 */
struct prop_trace {
	struct prop_op *ops;
	size_t          n_ops;
	int64_t         base_now_us;
	int64_t         clock_shift_us;
	int64_t         fail_at;
};

/**
 * struct prop_counters - scalar observations collected while a trace runs.
 *
 * Invariants are expressed over these counters, so a failure names the exact
 * quantity that disagreed instead of only saying "projection differs".
 */
struct prop_counters {
	int64_t ops_total;
	int64_t ops_ok;
	int64_t ops_error;
	/* Distinct logins that really inserted a row; must equal db_counts.total. */
	int64_t expected_total;
	/* Idempotent retries: observed existing=true responses. */
	int64_t retries_observed;
	/* existing=true responses with no prior successful insert (must be 0). */
	int64_t retries_expected;
	int64_t wrong_transitions;
	int64_t duplicate_session_ids;
	int64_t degraded_transitions;
	int64_t degraded_recoveries;
	int64_t expected_degraded;
	int64_t fail_injected;
	int64_t active_count;
};

/**
 * struct prop_projection - observable state after replaying a trace.
 *
 * state is an opaque JSON object:
 *   "events":       event_id -> status,
 *   "active_model": set of event_ids the model thinks are active,
 *   "active_db":    set of event_ids the database reports as active,
 *   "degraded":     final session manager degradation flag.
 * UUIDv7 session ids embed creation time and differ between fresh databases,
 * so they are used only for Confirm/Logout dispatch and are never part of the
 * projection. Counters and db_counts accompany it for the scalar invariants.
 */
struct prop_projection {
	json_t                      *state;
	struct prop_counters         counters;
	struct sessd_db_event_counts db_counts;
	bool                         degraded;
};

static inline const char *
prop_method_name(enum prop_op_kind kind)
{
	switch (kind) {
	case PROP_OP_LOGIN:
		return "io.sessd.Login";
	case PROP_OP_LOGIN_CONFIRMED:
		return "io.sessd.LoginConfirmed";
	case PROP_OP_LOGIN_FAILED:
		return "io.sessd.LoginFailed";
	case PROP_OP_CONFIRM:
		return "io.sessd.Confirm";
	case PROP_OP_LOGOUT:
		return "io.sessd.Logout";
	case PROP_OP_WHO:
		return "io.sessd.Who";
	case PROP_OP_LAST:
		return "io.sessd.Last";
	case PROP_OP_STATUS:
		return "io.sessd.Status";
	case PROP_OP_KIND_COUNT:
	default:
		return "io.sessd.Status";
	}
}

static inline bool
prop_kind_has_event_id(enum prop_op_kind kind)
{
	return kind <= PROP_OP_LOGOUT;
}

static inline bool
prop_kind_is_login(enum prop_op_kind kind)
{
	return kind == PROP_OP_LOGIN || kind == PROP_OP_LOGIN_CONFIRMED ||
	       kind == PROP_OP_LOGIN_FAILED;
}

static inline const char *
prop_status_name(enum sessd_event_status status)
{
	switch (status) {
	case SESSD_EVENT_PENDING:
		return "pending";
	case SESSD_EVENT_CONFIRMED:
		return "confirmed";
	case SESSD_EVENT_CLOSED:
		return "closed";
	case SESSD_EVENT_ABORTED:
		return "aborted";
	default:
		return "none";
	}
}

/**
 * prop_op_build() - fill one operation and its parsed request object.
 *
 * Returns 0 or a negative errno. The request owns its parameters object.
 */
static inline int
prop_op_build(struct prop_op *op, enum prop_op_kind kind, const char *event_id, const char *user,
              int64_t timestamp_us, uid_t uid, pid_t peer_pid)
{
	json_t *request;
	json_t *parameters;

	memset(op, 0, sizeof(*op));
	op->kind = kind;
	op->timestamp_us = timestamp_us;
	op->uid = uid;
	op->peer_pid = peer_pid;
	(void)snprintf(op->event_id, sizeof(op->event_id), "%s", event_id);
	(void)snprintf(op->user, sizeof(op->user), "%s", user);

	request = json_object();
	parameters = json_object();
	if (request == NULL || parameters == NULL) {
		json_decref(parameters);
		json_decref(request);
		return -ENOMEM;
	}
	if (json_object_set_new(request, "method", json_string(prop_method_name(kind))) != 0 ||
	    json_object_set_new(request, "parameters", parameters) != 0) {
		json_decref(request);
		return -ENOMEM;
	}
	/* Ownership of parameters moved into request; never release it directly. */
	if (kind <= PROP_OP_LOGIN_FAILED) {
		(void)json_object_set_new(parameters, "event_id", json_string(op->event_id));
		(void)json_object_set_new(parameters, "user", json_string(op->user));
		(void)json_object_set_new(parameters, "tty", json_string("pts/0"));
		(void)json_object_set_new(parameters, "host", json_string("example.test"));
		(void)json_object_set_new(parameters, "service", json_string("sshd"));
		if (kind == PROP_OP_LOGIN_CONFIRMED || kind == PROP_OP_LOGIN_FAILED) {
			(void)json_object_set_new(parameters, "timestamp_us",
			                          json_integer((json_int_t)timestamp_us));
		}
		(void)json_object_set_new(parameters, "pid", json_integer((json_int_t)peer_pid));
	} else if (kind == PROP_OP_CONFIRM || kind == PROP_OP_LOGOUT) {
		/* Filled by prop_run() from the observed session id. */
		(void)json_object_set_new(parameters, "session_id", json_string(""));
		if (kind == PROP_OP_LOGOUT && timestamp_us != 0) {
			(void)json_object_set_new(parameters, "logout_us",
			                          json_integer((json_int_t)timestamp_us));
		}
	}
	op->request = request;
	return 0;
}

static inline void
prop_make_event_id(char *out, size_t size, uint32_t a, uint32_t b, uint32_t c)
{
	(void)snprintf(out, size, "p%08x-%04x-%04x-%04x-%08x", (unsigned int)a,
	               (unsigned int)(b & 0xffffU), (unsigned int)(c & 0xffffU),
	               (unsigned int)((b >> 16U) & 0xffffU), (unsigned int)c);
}

/**
 * prop_trace_generate() - build a seed-deterministic trace.
 *
 * Determinism: the clock anchor is read once and rounded down to a whole
 * second, so the two traces generated inside one prop_case_run() share it.
 * All explicit timestamps are offsets of a few seconds around that anchor and
 * stay inside the dispatcher's accepted window. Session ids (UUIDv7) are
 * intentionally NOT part of the projection - they embed creation time and
 * differ between two fresh databases. The projection is keyed by event_id and
 * records statuses, so two independent replays produce equal projections.
 */
static inline int
prop_trace_generate(struct prop_rng *rng, size_t n_ops, struct prop_trace *out)
{
	static const char *const users[] = { "alice", "bob", "carol", "dave" };
	char (*ids)[SESSD_UUID_STR_LEN];
	size_t  n_ids = 0;
	size_t  index;
	int64_t now_us = 0;

	memset(out, 0, sizeof(*out));
	out->fail_at = -1;
	if (sessd_time_now_us(&now_us) != 0) {
		return -EIO;
	}
	/* Round to a whole second so both traces in one case share the anchor. */
	out->base_now_us = now_us - (now_us % SESSD_USEC_PER_SECOND);
	if (n_ops == 0U) {
		return 0;
	}
	ids = calloc(n_ops, sizeof(*ids));
	if (ids == NULL) {
		return -ENOMEM;
	}
	out->ops = calloc(n_ops, sizeof(*out->ops));
	if (out->ops == NULL) {
		free(ids);
		return -ENOMEM;
	}
	out->n_ops = n_ops;

	for (index = 0; index < n_ops; ++index) {
		static const char *const no_id[] = { "" };
		const char              *user = users[prop_rng_u32(rng) % SESSD_ARRAY_SIZE(users)];
		enum prop_op_kind        kind;
		bool                     fresh = false;
		char                     new_id[SESSD_UUID_STR_LEN];
		const char              *event_id = no_id[0];
		int64_t                  timestamp_us = 0;
		uint32_t                 roll = prop_rng_u32(rng) % 100U;
		uid_t                    uid = 0;
		pid_t                    peer_pid = prop_rng_u32(rng) % 2U == 0U ? 0 : 4242;

		if (n_ids > 0U && roll < 25U) {
			/* Deliberate idempotency retry of an earlier event id. */
			event_id = ids[prop_rng_u32(rng) % n_ids];
			kind = roll % 2U == 0U ? PROP_OP_LOGIN : PROP_OP_LOGIN_CONFIRMED;
			fresh = false;
		} else if (index == 0U || roll < 45U) {
			kind = PROP_OP_LOGIN;
			fresh = true;
		} else if (roll < 58U) {
			kind = PROP_OP_LOGIN_CONFIRMED;
			fresh = true;
		} else if (roll < 68U) {
			kind = PROP_OP_LOGIN_FAILED;
			fresh = true;
		} else if (roll < 80U) {
			kind = PROP_OP_CONFIRM;
		} else if (roll < 90U) {
			kind = PROP_OP_LOGOUT;
		} else {
			static const enum prop_op_kind readonly[] = {
				PROP_OP_WHO,
				PROP_OP_LAST,
				PROP_OP_STATUS,
			};

			kind = readonly[prop_rng_u32(rng) % SESSD_ARRAY_SIZE(readonly)];
		}

		if (prop_kind_has_event_id(kind)) {
			if (fresh) {
				prop_make_event_id(new_id, sizeof(new_id), prop_rng_u32(rng),
				                   prop_rng_u32(rng), prop_rng_u32(rng));
				(void)snprintf(ids[n_ids], sizeof(ids[n_ids]), "%s", new_id);
				event_id = ids[n_ids];
				n_ids += 1U;
			} else if (event_id[0] == '\0') {
				/* A permuted Confirm/Logout may precede any login; use an
				 * id that exists nowhere so the call is a clean NotFound. */
				prop_make_event_id(new_id, sizeof(new_id), prop_rng_u32(rng),
				                   prop_rng_u32(rng), prop_rng_u32(rng));
				event_id = new_id;
			}
		}

		if (kind == PROP_OP_LOGIN_CONFIRMED || kind == PROP_OP_LOGIN_FAILED) {
			timestamp_us = now_us + prop_rng_i64(rng, -30, -1) * SESSD_USEC_PER_SECOND;
		} else if (kind == PROP_OP_LOGOUT) {
			/* After every generated login, and inside the 60 s future skew. */
			timestamp_us = now_us + INT64_C(10) * SESSD_USEC_PER_SECOND;
		}
		if (!prop_kind_has_event_id(kind)) {
			uid = prop_rng_u32(rng) % 2U == 0U ? 0U : 1000U;
		}
		if (prop_op_build(&out->ops[index], kind, event_id, user, timestamp_us, uid,
		                  peer_pid) != 0) {
			free(ids);
			return -ENOMEM;
		}
	}
	free(ids);
	return 0;
}

static inline void
prop_op_shift_timestamps(struct prop_op *op, int64_t delta)
{
	json_t *parameters;

	op->timestamp_us += delta;
	if (op->request == NULL) {
		return;
	}
	parameters = json_object_get(op->request, "parameters");
	if (parameters == NULL) {
		return;
	}
	if (json_is_integer(json_object_get(parameters, "timestamp_us"))) {
		json_object_set_new(parameters, "timestamp_us",
		                    json_integer(json_integer_value(json_object_get(
							 parameters, "timestamp_us")) +
		                                 (json_int_t)delta));
	}
	if (json_is_integer(json_object_get(parameters, "logout_us"))) {
		json_object_set_new(
			parameters, "logout_us",
			json_integer(json_integer_value(json_object_get(parameters, "logout_us")) +
			             (json_int_t)delta));
	}
}

static inline int
prop_trace_reserve(struct prop_trace *trace, size_t needed)
{
	struct prop_op *grown;
	size_t          index;

	if (needed <= trace->n_ops) {
		return 0;
	}
	grown = realloc(trace->ops, needed * sizeof(*grown));
	if (grown == NULL) {
		return -ENOMEM;
	}
	for (index = trace->n_ops; index < needed; ++index) {
		memset(&grown[index], 0, sizeof(grown[index]));
	}
	trace->ops = grown;
	trace->n_ops = needed;
	return 0;
}

/**
 * prop_trace_apply_xf() - apply transforms in a fixed, deterministic order.
 *
 * Clock shift first (so duplicated ops inherit it), then error injection,
 * permutation and finally duplication. The rng is the same one used by the
 * generator, so a seed reproduces the transformed trace exactly.
 */
static inline void
prop_trace_apply_xf(struct prop_rng *rng, prop_xf_t xf, struct prop_trace *trace)
{
	size_t index;

	if ((xf & PROP_XF_SHIFT_CLOCK) != 0U && trace->n_ops > 0U) {
		int64_t shift =
			prop_rng_i64(rng, -20 * SESSD_USEC_PER_SECOND, 20 * SESSD_USEC_PER_SECOND);

		trace->clock_shift_us = shift;
		for (index = 0; index < trace->n_ops; ++index) {
			prop_op_shift_timestamps(&trace->ops[index], shift);
		}
	}
	if ((xf & PROP_XF_INJECT_ERROR) != 0U && trace->n_ops > 0U) {
		trace->fail_at = (int64_t)(trace->n_ops / 2U);
	}
	if ((xf & PROP_XF_PERMUTE) != 0U && trace->n_ops > 1U) {
		for (index = trace->n_ops - 1U; index > 0U; --index) {
			size_t         other = prop_rng_u32(rng) % (uint32_t)(index + 1U);
			struct prop_op tmp = trace->ops[index];

			trace->ops[index] = trace->ops[other];
			trace->ops[other] = tmp;
		}
	}
	if ((xf & PROP_XF_DUPLICATE) != 0U && trace->n_ops > 0U) {
		size_t original = trace->n_ops;
		size_t copies = 0;

		for (index = 0; index < original; ++index) {
			if (index % 3U == 0U) {
				++copies;
			}
		}
		if (prop_trace_reserve(trace, original + copies) == 0) {
			size_t next = original;

			for (index = 0; index < original; ++index) {
				struct prop_op *source = &trace->ops[index];
				struct prop_op *target;

				if (index % 3U != 0U || next >= trace->n_ops ||
				    source->request == NULL) {
					continue;
				}
				target = &trace->ops[next++];
				target->kind = source->kind;
				(void)snprintf(target->event_id, sizeof(target->event_id), "%s",
				               source->event_id);
				(void)snprintf(target->user, sizeof(target->user), "%s",
				               source->user);
				target->timestamp_us = source->timestamp_us;
				target->uid = source->uid;
				target->peer_pid = source->peer_pid;
				target->request = json_deep_copy(source->request);
			}
			/* Shrink back when an allocation failed mid-copy. */
			if (next < trace->n_ops) {
				for (index = next; index < trace->n_ops; ++index) {
					json_decref(trace->ops[index].request);
					memset(&trace->ops[index], 0, sizeof(trace->ops[index]));
				}
				trace->n_ops = next;
			}
		}
	}
}

static inline void
prop_trace_free(struct prop_trace *trace)
{
	size_t index;

	if (trace->ops != NULL) {
		for (index = 0; index < trace->n_ops; ++index) {
			json_decref(trace->ops[index].request);
		}
	}
	free(trace->ops);
	memset(trace, 0, sizeof(*trace));
}

/**
 * prop_expected_status() - model the status an operation must leave behind.
 *
 * old_status is the status observed before the call, ok says whether dispatch
 * returned a success envelope, and retry says an idempotent login was reused.
 */
static inline const char *
prop_expected_status(enum prop_op_kind kind, const char *old_status, bool ok, bool retry)
{
	if (!ok || retry) {
		return old_status == NULL ? "none" : old_status;
	}
	switch (kind) {
	case PROP_OP_LOGIN:
		return "pending";
	case PROP_OP_LOGIN_CONFIRMED:
		return "confirmed";
	case PROP_OP_LOGIN_FAILED:
		return "closed";
	case PROP_OP_CONFIRM:
		return old_status != NULL && strcmp(old_status, "pending") == 0 ? "confirmed"
		                                                                : old_status;
	case PROP_OP_LOGOUT:
		return old_status != NULL && strcmp(old_status, "confirmed") == 0 ? "closed"
		                                                                  : old_status;
	case PROP_OP_WHO:
	case PROP_OP_LAST:
	case PROP_OP_STATUS:
		return old_status == NULL ? "none" : old_status;
	default:
		return old_status == NULL ? "none" : old_status;
	}
}

/**
 * prop_run() - replay a trace and build its observable projection.
 *
 * Returns 0 on success or a negative errno when the projection itself cannot
 * be built (allocation or database read failure). Invariant violations are
 * recorded in the projection, not returned as errors; call
 * prop_check_invariants() to classify them.
 */
static inline int
prop_run(struct sessd_db *db, struct sessd_session_manager *session, struct sessd_live_state *live,
         struct prop_trace *trace, struct prop_projection *out)
{
	json_t                 *events;
	json_t                 *seen_logins;
	json_t                 *sid_by_event;
	json_t                 *active_model;
	json_t                 *active_db;
	json_t                 *state;
	struct sessd_session_t *rows = NULL;
	size_t                  row_count = 0;
	size_t                  index;
	bool                    was_degraded;

	memset(out, 0, sizeof(*out));
	state = json_object();
	events = json_object();
	seen_logins = json_object();
	sid_by_event = json_object();
	active_model = json_object();
	active_db = json_object();
	if (state == NULL || events == NULL || seen_logins == NULL || sid_by_event == NULL ||
	    active_model == NULL || active_db == NULL) {
		json_decref(active_db);
		json_decref(active_model);
		json_decref(sid_by_event);
		json_decref(seen_logins);
		json_decref(events);
		json_decref(state);
		return -ENOMEM;
	}
	(void)json_object_set_new(state, "events", events);
	(void)json_object_set_new(state, "active_model", active_model);
	(void)json_object_set_new(state, "active_db", active_db);
	out->state = state;
	was_degraded = session != NULL ? session->db_degraded : false;

	for (index = 0; index < trace->n_ops; ++index) {
		struct prop_op             *op = &trace->ops[index];
		struct sessd_event_lookup_t lookup;
		json_t                     *response;
		json_t                     *params;
		const char                 *error_text;
		const char                 *old_status = NULL;
		const char                 *expected;
		const char                 *observed_status = "none";
		bool                        ok;
		bool                        retry = false;
		bool                        found;

		if (trace->fail_at >= 0 && (int64_t)index == trace->fail_at) {
			(void)sessd_session_note_db_failure(session, -EIO);
			out->counters.fail_injected += 1;
			out->counters.expected_degraded = 1;
		}
		if ((op->kind == PROP_OP_CONFIRM || op->kind == PROP_OP_LOGOUT) &&
		    op->request != NULL && op->event_id[0] != '\0') {
			/* Resolve the generated UUIDv7 session id for this event so
			 * Confirm/Logout can target it. The id is not part of the
			 * projection: it differs between fresh databases. */
			if (sessd_db_event_find_by_event_id(db, op->event_id, &lookup) == 0) {
				params = json_object_get(op->request, "parameters");
				if (params != NULL) {
					(void)json_object_set_new(params, "session_id",
					                          json_string(lookup.session_id));
				}
			}
		}
		response = sessd_varlink_dispatch(db, session, live, NULL, op->uid, op->peer_pid,
		                                  -1, op->request);
		out->counters.ops_total += 1;
		error_text = response == NULL
		                     ? "internal_error"
		                     : json_string_value(json_object_get(response, "error"));
		ok = error_text == NULL;
		if (ok) {
			out->counters.ops_ok += 1;
		} else {
			out->counters.ops_error += 1;
		}

		if (prop_kind_is_login(op->kind) && op->event_id[0] != '\0') {
			bool already = json_object_get(seen_logins, op->event_id) != NULL;

			/* Login handlers put "existing" at the top level of the
			 * response. A correct idempotent retry reports existing=true
			 * only after an earlier successful insert of that event id.
			 * A claim without a prior insert is a trend/idempotency bug. */
			retry = ok && json_is_true(json_object_get(response, "existing"));
			if (retry) {
				out->counters.retries_observed += 1;
				if (!already) {
					out->counters.retries_expected += 1;
				}
			} else if (ok && !already) {
				out->counters.expected_total += 1;
			}
			if (ok) {
				(void)json_object_set_new(seen_logins, op->event_id, json_true());
			}
		}

		{
			const json_t *stored = json_object_get(events, op->event_id);

			if (stored != NULL) {
				old_status = json_string_value(stored);
			}
		}
		expected = prop_expected_status(op->kind, old_status, ok, retry);
		/* Compare before mutating events: expected may alias the value
		 * stored in events, which set_new below would invalidate. */
		found = op->event_id[0] != '\0' &&
		        sessd_db_event_find_by_event_id(db, op->event_id, &lookup) == 0;
		observed_status = found ? prop_status_name(lookup.status) : "none";
		if (strcmp(expected, observed_status) != 0) {
			out->counters.wrong_transitions += 1;
		}
		if (found) {
			json_t *previous_sid;

			previous_sid = json_object_get(sid_by_event, op->event_id);
			if (previous_sid != NULL &&
			    strcmp(json_string_value(previous_sid), lookup.session_id) != 0) {
				out->counters.duplicate_session_ids += 1;
			} else if (previous_sid == NULL) {
				(void)json_object_set_new(sid_by_event, op->event_id,
				                          json_string(lookup.session_id));
			}
			(void)json_object_set_new(events, op->event_id,
			                          json_string(observed_status));
		}
		json_decref(response);

		if (session != NULL) {
			if (!was_degraded && session->db_degraded) {
				out->counters.degraded_transitions += 1;
			} else if (was_degraded && !session->db_degraded) {
				out->counters.degraded_recoveries += 1;
			}
			was_degraded = session->db_degraded;
		}
	}

	/* Both active sets are keyed by event_id. A session_id embeds creation
	 * time, so keying on it would make two fresh replays look different. */
	{
		void *iter = json_object_iter(events);

		while (iter != NULL) {
			const char *status = json_string_value(json_object_iter_value(iter));

			if (status != NULL && strcmp(status, "confirmed") == 0) {
				(void)json_object_set_new(active_model, json_object_iter_key(iter),
				                          json_true());
			}
			iter = json_object_iter_next(events, iter);
		}
	}
	if (sessd_db_session_list_active(db, &rows, &row_count) == 0) {
		for (index = 0; index < row_count; ++index) {
			(void)json_object_set_new(active_db, rows[index].event_id, json_true());
		}
		out->counters.active_count = (int64_t)row_count;
	} else {
		out->counters.active_count = -1;
	}
	sessd_db_sessions_free(rows);
	(void)sessd_db_event_counts(db, &out->db_counts);

	out->degraded = session != NULL ? session->db_degraded : false;
	(void)json_object_set_new(state, "degraded", json_boolean(out->degraded));
	return 0;
}

static inline void
prop_projection_free(struct prop_projection *projection)
{
	json_decref(projection->state);
	memset(projection, 0, sizeof(*projection));
}

static inline int
prop_projection_equal(const struct prop_projection *a, const struct prop_projection *b, char *diff,
                      size_t diff_size)
{
	const struct prop_counters *x = &a->counters;
	const struct prop_counters *y = &b->counters;

	if (diff != NULL && diff_size > 0U) {
		diff[0] = '\0';
	}
	if (!json_equal(a->state, b->state)) {
		if (diff != NULL) {
			(void)snprintf(diff, diff_size, "projection state differs");
		}
		return 1;
	}
	if (memcmp(x, y, sizeof(*x)) != 0) {
		if (diff != NULL) {
			(void)snprintf(
				diff, diff_size,
				"counters differ (total %lld/%lld, retries %lld/%lld, "
				"wrong %lld/%lld)",
				(long long)x->expected_total, (long long)y->expected_total,
				(long long)x->retries_observed, (long long)y->retries_observed,
				(long long)x->wrong_transitions, (long long)y->wrong_transitions);
		}
		return 1;
	}
	if (memcmp(&a->db_counts, &b->db_counts, sizeof(a->db_counts)) != 0) {
		if (diff != NULL) {
			(void)snprintf(diff, diff_size, "db counts differ (total %lld/%lld)",
			               (long long)a->db_counts.total,
			               (long long)b->db_counts.total);
		}
		return 1;
	}
	if (a->degraded != b->degraded) {
		if (diff != NULL) {
			(void)snprintf(diff, diff_size, "degraded flag differs (%d/%d)",
			               a->degraded, b->degraded);
		}
		return 1;
	}
	return 0;
}

/**
 * prop_check_invariants() - validate the projection's six required properties.
 *
 * Covers trend idempotency, active set, sticky degradation, no wrong
 * transitions, event_id uniqueness and count totals. Returns 0 when all hold,
 * 1 otherwise with a short explanation in diff.
 */
static inline int
prop_check_invariants(const struct prop_projection *p, char *diff, size_t diff_size)
{
	const struct prop_counters         *c = &p->counters;
	const struct sessd_db_event_counts *counts = &p->db_counts;
	json_t                             *active_model;
	json_t                             *active_db;

	if (diff != NULL && diff_size > 0U) {
		diff[0] = '\0';
	}
#define PROP_INVARIANT_FAIL(format, ...)                                                           \
	do {                                                                                       \
		if (diff != NULL && diff_size > 0U) {                                              \
			(void)snprintf(diff, diff_size, format, ##__VA_ARGS__);                    \
		}                                                                                  \
		return 1;                                                                          \
	} while (0)

	if (c->degraded_recoveries != 0) {
		PROP_INVARIANT_FAIL("degradation is not sticky: %lld recovery(s)",
		                    (long long)c->degraded_recoveries);
	}
	if (c->wrong_transitions != 0) {
		PROP_INVARIANT_FAIL("wrong state transition count is %lld",
		                    (long long)c->wrong_transitions);
	}
	if (c->duplicate_session_ids != 0) {
		PROP_INVARIANT_FAIL("event_id uniqueness broken: %lld session id collision(s)",
		                    (long long)c->duplicate_session_ids);
	}
	if (c->retries_expected != 0) {
		PROP_INVARIANT_FAIL("trend idempotency broken: %lld existing=true response(s) "
		                    "without a prior insert",
		                    (long long)c->retries_expected);
	}
	if (counts->total != c->expected_total) {
		PROP_INVARIANT_FAIL("counts total broken: %lld rows for %lld distinct inserts",
		                    (long long)counts->total, (long long)c->expected_total);
	}
	if (counts->total !=
	    counts->confirmed + counts->pending + counts->closed + counts->aborted) {
		PROP_INVARIANT_FAIL("db total %lld differs from the sum of its buckets",
		                    (long long)counts->total);
	}
	if (c->ops_total != c->ops_ok + c->ops_error) {
		PROP_INVARIANT_FAIL("operation accounting broken: %lld total, %lld ok, %lld error",
		                    (long long)c->ops_total, (long long)c->ops_ok,
		                    (long long)c->ops_error);
	}
	if (c->expected_degraded != 0 && (c->fail_injected != 1 || !p->degraded)) {
		if (diff != NULL && diff_size > 0U) {
			(void)snprintf(diff, diff_size, "%s",
			               "injected failure did not enter sticky degradation");
		}
		return 1;
	}
	active_model = json_object_get(p->state, "active_model");
	active_db = json_object_get(p->state, "active_db");
	if (active_model == NULL || active_db == NULL) {
		if (diff != NULL && diff_size > 0U) {
			(void)snprintf(diff, diff_size, "%s",
			               "projection is missing its active sets");
		}
		return 1;
	}
	if (!json_equal(active_model, active_db)) {
		PROP_INVARIANT_FAIL("active set mismatch: model %u row(s), database %u row(s)",
		                    (unsigned int)json_object_size(active_model),
		                    (unsigned int)json_object_size(active_db));
	}
	if (c->active_count != (int64_t)json_object_size(active_model)) {
		PROP_INVARIANT_FAIL("active count %lld differs from the model's %u row(s)",
		                    (long long)c->active_count,
		                    (unsigned int)json_object_size(active_model));
	}
#undef PROP_INVARIANT_FAIL
	return 0;
}

static inline void
prop_corpus_path(uint64_t seed, prop_xf_t xf, char *path, size_t size)
{
	(void)snprintf(path, size, "%s/sessd-prop-%016llx-%08x.json", PROP_CORPUS_DIR,
	               (unsigned long long)seed, (unsigned int)xf);
}

/**
 * prop_corpus_save() - persist a trace as JSON under /tmp/sessd-scratch.
 *
 * Returns 0 or a negative errno.
 */
static inline int
prop_corpus_save(uint64_t seed, prop_xf_t xf, const struct prop_trace *trace)
{
	json_t *root;
	json_t *ops;
	char    path[256];
	size_t  index;
	int     rc;

	if (mkdir(PROP_CORPUS_DIR, 0700) != 0 && errno != EEXIST) {
		return -EIO;
	}
	root = json_object();
	ops = json_array();
	if (root == NULL || ops == NULL) {
		json_decref(ops);
		json_decref(root);
		return -ENOMEM;
	}
	(void)json_object_set_new(root, "seed", json_integer((json_int_t)seed));
	(void)json_object_set_new(root, "n_ops", json_integer((json_int_t)trace->n_ops));
	(void)json_object_set_new(root, "base_now_us",
	                          json_integer((json_int_t)trace->base_now_us));
	(void)json_object_set_new(root, "clock_shift_us",
	                          json_integer((json_int_t)trace->clock_shift_us));
	(void)json_object_set_new(root, "fail_at", json_integer((json_int_t)trace->fail_at));
	for (index = 0; index < trace->n_ops; ++index) {
		const struct prop_op *op = &trace->ops[index];
		json_t               *entry = json_object();

		if (entry == NULL) {
			rc = -ENOMEM;
			goto fail;
		}
		(void)json_object_set_new(entry, "kind", json_integer((json_int_t)op->kind));
		(void)json_object_set_new(entry, "event_id", json_string(op->event_id));
		(void)json_object_set_new(entry, "user", json_string(op->user));
		(void)json_object_set_new(entry, "timestamp_us",
		                          json_integer((json_int_t)op->timestamp_us));
		(void)json_object_set_new(entry, "uid", json_integer((json_int_t)op->uid));
		(void)json_object_set_new(entry, "peer_pid",
		                          json_integer((json_int_t)op->peer_pid));
		if (op->request != NULL) {
			(void)json_object_set(entry, "request", op->request);
		}
		if (json_array_append_new(ops, entry) != 0) {
			json_decref(entry);
			rc = -ENOMEM;
			goto fail;
		}
	}
	(void)json_object_set_new(root, "ops", ops);
	prop_corpus_path(seed, xf, path, sizeof(path));
	rc = json_dump_file(root, path, JSON_COMPACT) == 0 ? 0 : -EIO;
	json_decref(root);
	return rc;

fail:
	json_decref(ops);
	json_decref(root);
	return rc;
}

/**
 * prop_corpus_load() - restore a saved trace and rebase its timestamps.
 *
 * The wall-clock anchor is refreshed so an old corpus stays inside the
 * dispatcher's accepted timestamp window. The operation pattern, ids and
 * transforms are unchanged. Returns 0 or a negative errno.
 */
static inline int
prop_corpus_load(uint64_t seed, prop_xf_t xf, struct prop_trace *out)
{
	json_error_t error;
	json_t      *root;
	json_t      *ops;
	char         path[256];
	int64_t      now_us = 0;
	int64_t      rebase_us;
	int64_t      old_base;
	size_t       index;
	size_t       count;

	memset(out, 0, sizeof(*out));
	prop_corpus_path(seed, xf, path, sizeof(path));
	root = json_load_file(path, 0, &error);
	if (root == NULL) {
		return -ENOENT;
	}
	ops = json_object_get(root, "ops");
	count = json_array_size(ops);
	old_base = (int64_t)json_integer_value(json_object_get(root, "base_now_us"));
	if (sessd_time_now_us(&now_us) != 0) {
		json_decref(root);
		return -EIO;
	}
	rebase_us = now_us - old_base;
	out->ops = calloc(count == 0U ? 1U : count, sizeof(*out->ops));
	if (out->ops == NULL) {
		json_decref(root);
		return -ENOMEM;
	}
	out->n_ops = count;
	out->base_now_us = now_us;
	out->clock_shift_us = (int64_t)json_integer_value(json_object_get(root, "clock_shift_us"));
	out->fail_at = (int64_t)json_integer_value(json_object_get(root, "fail_at"));

	for (index = 0; index < count; ++index) {
		json_t         *entry = json_array_get(ops, index);
		struct prop_op *op = &out->ops[index];
		json_t         *request = json_object_get(entry, "request");

		op->kind = (enum prop_op_kind)json_integer_value(json_object_get(entry, "kind"));
		(void)snprintf(op->event_id, sizeof(op->event_id), "%s",
		               json_string_value(json_object_get(entry, "event_id")));
		const char *saved_user = json_string_value(json_object_get(entry, "user"));

		(void)snprintf(op->user, sizeof(op->user), "%s",
		               saved_user == NULL ? "" : saved_user);
		op->timestamp_us =
			(int64_t)json_integer_value(json_object_get(entry, "timestamp_us")) +
			rebase_us;
		op->uid = (uid_t)json_integer_value(json_object_get(entry, "uid"));
		op->peer_pid = (pid_t)json_integer_value(json_object_get(entry, "peer_pid"));
		if (request != NULL) {
			json_incref(request);
			op->request = request;
			prop_op_shift_timestamps(op, rebase_us);
		}
	}
	json_decref(root);
	return 0;
}

struct prop_context {
	struct sessd_db             *db;
	struct sessd_session_manager session;
	struct sessd_live_state     *live;
};

static inline int
prop_context_init(struct prop_context *ctx)
{
	memset(ctx, 0, sizeof(*ctx));
	if (sessd_db_open(":memory:", &ctx->db) != 0) {
		return -1;
	}
	if (sessd_session_init(&ctx->session, ctx->db, SESSD_SESSION_DEFAULT_TIMEOUT_US) != 0) {
		goto fail;
	}
	if (sessd_live_state_init(SESSD_LIVE_STATE_STANDALONE, ctx->db, &ctx->session, NULL,
	                          &ctx->live) != 0) {
		goto fail;
	}
	return 0;

fail:
	sessd_live_state_destroy(ctx->live);
	(void)sessd_db_close(ctx->db);
	memset(ctx, 0, sizeof(*ctx));
	return -1;
}

static inline void
prop_context_fini(struct prop_context *ctx)
{
	sessd_live_state_destroy(ctx->live);
	(void)sessd_db_close(ctx->db);
	memset(ctx, 0, sizeof(*ctx));
}

/**
 * prop_case_run() - entry point: generate, transform, replay twice, compare.
 *
 * Two independent traces from the same seed are replayed against two fresh
 * in-memory databases. Equal projections prove determinism; the invariant
 * check classifies the state-machine properties. Returns 0 on success, 1 on
 * failure, and writes a TAP-style diagnostic through the harness on failure.
 */
static inline int
prop_case_run(uint64_t seed, size_t n_ops, prop_xf_t xf)
{
	struct prop_rng        rng_a;
	struct prop_rng        rng_b;
	struct prop_trace      trace_a;
	struct prop_trace      trace_b;
	struct prop_projection proj_a;
	struct prop_projection proj_b;
	struct prop_context    ctx_a;
	struct prop_context    ctx_b;
	char                   diff[PROP_DIFF_SIZE];
	bool                   trace_a_ok = false;
	bool                   trace_b_ok = false;
	bool                   proj_a_ok = false;
	bool                   proj_b_ok = false;
	bool                   ctx_a_ok = false;
	bool                   ctx_b_ok = false;
	int                    rc = 1;

	diff[0] = '\0';
	memset(&trace_a, 0, sizeof(trace_a));
	memset(&trace_b, 0, sizeof(trace_b));
	memset(&proj_a, 0, sizeof(proj_a));
	memset(&proj_b, 0, sizeof(proj_b));
	memset(&ctx_a, 0, sizeof(ctx_a));
	memset(&ctx_b, 0, sizeof(ctx_b));

	prop_rng_init(&rng_a, seed);
	if (prop_trace_generate(&rng_a, n_ops, &trace_a) != 0) {
		(void)snprintf(diff, sizeof(diff), "failed to generate trace a");
		goto done;
	}
	prop_trace_apply_xf(&rng_a, xf, &trace_a);
	trace_a_ok = true;

	prop_rng_init(&rng_b, seed);
	if (prop_trace_generate(&rng_b, n_ops, &trace_b) != 0) {
		(void)snprintf(diff, sizeof(diff), "failed to generate trace b");
		goto done;
	}
	prop_trace_apply_xf(&rng_b, xf, &trace_b);
	trace_b_ok = true;

	if (prop_context_init(&ctx_a) != 0) {
		(void)snprintf(diff, sizeof(diff), "failed to init context a");
		goto done;
	}
	ctx_a_ok = true;
	if (prop_context_init(&ctx_b) != 0) {
		(void)snprintf(diff, sizeof(diff), "failed to init context b");
		goto done;
	}
	ctx_b_ok = true;
	if (prop_run(ctx_a.db, &ctx_a.session, ctx_a.live, &trace_a, &proj_a) != 0) {
		(void)snprintf(diff, sizeof(diff), "failed to replay trace a");
		goto done;
	}
	proj_a_ok = true;
	if (prop_run(ctx_b.db, &ctx_b.session, ctx_b.live, &trace_b, &proj_b) != 0) {
		(void)snprintf(diff, sizeof(diff), "failed to replay trace b");
		goto done;
	}
	proj_b_ok = true;
	if (prop_check_invariants(&proj_a, diff, sizeof(diff)) != 0) {
		goto done;
	}
	if (prop_check_invariants(&proj_b, diff, sizeof(diff)) != 0) {
		goto done;
	}
	if (prop_projection_equal(&proj_a, &proj_b, diff, sizeof(diff)) != 0) {
		goto done;
	}
	rc = 0;

done:
	if (rc != 0) {
		(void)prop_corpus_save(seed, xf, &trace_a);
		harness_write_failure(__FILE__, __LINE__, diff);
	}
	if (proj_b_ok) {
		prop_projection_free(&proj_b);
	}
	if (proj_a_ok) {
		prop_projection_free(&proj_a);
	}
	if (ctx_b_ok) {
		prop_context_fini(&ctx_b);
	}
	if (ctx_a_ok) {
		prop_context_fini(&ctx_a);
	}
	if (trace_b_ok) {
		prop_trace_free(&trace_b);
	}
	if (trace_a_ok) {
		prop_trace_free(&trace_a);
	}
	return rc;
}

#endif /* SESSD_TEST_PROP_H */
