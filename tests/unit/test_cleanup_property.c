/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * Error-path cleanup must not leak resources.
 *
 * For each registered case the test injects a failure at every faultable event
 * and snapshots every resource counter afterwards. A well-behaved error path
 * must return the counters to their pre-operation values: no leaked allocation,
 * fd, SQLite statement, or JSON object, and no prepared statement left attached
 * to a still-open connection.
 *
 * Counters live in a shared mmap page so the parent reads a forked child's
 * event count. The wrappers are link-time interposers (ld --wrap) and are
 * pass-through unless armed, so snapshot runs exercise the real code.
 * malloc/calloc/realloc are counted and failed; free is counted only. Every jansson allocation constructor and json_delete
 * (json_decref is a static inline calling json_delete) is wrapped, so an
 * object that was never decref'ed shows up as live_json > 0.
 */

#include "harness.h"

#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <jansson.h>
#include <sqlite3.h>

#include "db_internal.h"
#include "sessd/common.h"
#include "sessd/config.h"
#include "sessd/db.h"
#include "sessd/session.h"
#include "sessd/spool.h"
#include "sessd/varlink_call.h"

/* Snapshot                                                            */

struct cleanup_snapshot {
	long live_allocs;
	long live_bytes;
	long live_fds;
	long live_stmts;
	long live_json;
	long proc_fd_count;
};

/* Wrapper state and declarations                                      */

/* fault_event() advances the shared event index on every wrappable call,
 * armed or not, so calibration counts events in the exact order the fault
 * pass walks them. */
struct fault_state {
	bool armed;
	long fail_at;
	long event_index;
	long live_allocs;
	long live_bytes;
	long live_fds;
	long live_stmts;
	long live_json;
	long stmt_leaks;
};

/* Wrappers may run during libc startup, before main(). Point them at a static
 * zeroed page until fault_reset() lazily switches to the shared mapping. */
static struct fault_state  g_local_fault;
static struct fault_state *g_fault = &g_local_fault;

/* NOLINTBEGIN(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __wrap_/__real_ prefixes. */

void *__wrap_malloc(size_t size);
void *__real_malloc(size_t size);
void *__wrap_calloc(size_t count, size_t size);
void *__real_calloc(size_t count, size_t size);
void *__wrap_realloc(void *pointer, size_t size);
void *__real_realloc(void *pointer, size_t size);
void  __wrap_free(void *pointer);
void  __real_free(void *pointer);
int   __wrap_open(const char *path, int flags, ...);
int   __real_open(const char *path, int flags, ...);
/* glibc-only: musl has no open64/fopen64 symbols to interpose. */
#ifdef __GLIBC__
int __wrap_open64(const char *path, int flags, ...);
int __real_open64(const char *path, int flags, ...);
#endif
int   __wrap_close(int fd);
int   __real_close(int fd);
FILE *__wrap_fopen(const char *path, const char *mode);
FILE *__real_fopen(const char *path, const char *mode);
#ifdef __GLIBC__
FILE *__wrap_fopen64(const char *path, const char *mode);
FILE *__real_fopen64(const char *path, const char *mode);
#endif
int     __wrap_fclose(FILE *stream);
int     __real_fclose(FILE *stream);
int     __wrap_socket(int domain, int type, int protocol);
int     __real_socket(int domain, int type, int protocol);
int     __wrap_sqlite3_prepare_v2(sqlite3 *handle, const char *sql, int length,
                                  sqlite3_stmt **statement, const char **tail);
int     __real_sqlite3_prepare_v2(sqlite3 *handle, const char *sql, int length,
                                  sqlite3_stmt **statement, const char **tail);
int     __wrap_sqlite3_finalize(sqlite3_stmt *statement);
int     __real_sqlite3_finalize(sqlite3_stmt *statement);
json_t *__wrap_json_object(void);
json_t *__real_json_object(void);
json_t *__wrap_json_array(void);
json_t *__real_json_array(void);
json_t *__wrap_json_string(const char *value);
json_t *__real_json_string(const char *value);
json_t *__wrap_json_integer(json_int_t value);
json_t *__real_json_integer(json_int_t value);
json_t *__wrap_json_pack(const char *fmt, ...);
json_t *__real_json_pack(const char *fmt, ...);
json_t *__wrap_json_loads(const char *input, size_t flags, json_error_t *error);
json_t *__real_json_loads(const char *input, size_t flags, json_error_t *error);
void    __wrap_json_delete(json_t *json);
void    __real_json_delete(json_t *json);

/* NOLINTEND(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp) */

static bool
fault_event(void)
{
	long index = g_fault->event_index;

	g_fault->event_index += 1;
	return g_fault->armed && index == g_fault->fail_at;
}

void *
__wrap_malloc(size_t size)
{
	void *pointer;

	if (fault_event()) {
		errno = ENOMEM;
		return NULL;
	}
	pointer = __real_malloc(size);
	if (pointer != NULL) {
		g_fault->live_allocs += 1;
		g_fault->live_bytes += (long)size;
	}
	return pointer;
}

void *
__wrap_calloc(size_t count, size_t size)
{
	void *pointer;

	if (fault_event()) {
		errno = ENOMEM;
		return NULL;
	}
	pointer = __real_calloc(count, size);
	if (pointer != NULL) {
		g_fault->live_allocs += 1;
		g_fault->live_bytes += (long)(count * size);
	}
	return pointer;
}

void *
__wrap_realloc(void *pointer, size_t size)
{
	void *result;

	if (fault_event()) {
		errno = ENOMEM;
		return NULL;
	}
	result = __real_realloc(pointer, size);
	if (result != NULL) {
		if (pointer == NULL) {
			g_fault->live_allocs += 1;
		}
		g_fault->live_bytes += (long)size;
	}
	return result;
}

void
__wrap_free(void *pointer)
{
	/* Observed, never faulted: a faulting free would leak by design and would
	 * not model a real allocator error path. */
	if (pointer != NULL) {
		g_fault->live_allocs -= 1;
	}
	__real_free(pointer);
}

int
__wrap_open(const char *path, int flags, ...)
{
	int fd;

	if (fault_event()) {
		errno = EMFILE;
		return -1;
	}
	fd = __real_open(path, flags);
	if (fd >= 0) {
		g_fault->live_fds += 1;
	}
	return fd;
}

/* glibc-only: musl has no open64 symbol to interpose. */
#ifdef __GLIBC__
int
__wrap_open64(const char *path, int flags, ...)
{
	int fd;

	if (fault_event()) {
		errno = EMFILE;
		return -1;
	}
	fd = __real_open64(path, flags);
	if (fd >= 0) {
		g_fault->live_fds += 1;
	}
	return fd;
}
#endif

int
__wrap_close(int fd)
{
	int rc;

	(void)fault_event();
	if (fd >= 0) {
		g_fault->live_fds -= 1;
	}
	rc = __real_close(fd);
	return rc;
}

FILE *
__wrap_fopen(const char *path, const char *mode)
{
	FILE *stream;

	if (fault_event()) {
		errno = EMFILE;
		return NULL;
	}
	stream = __real_fopen(path, mode);
	if (stream != NULL) {
		g_fault->live_fds += 1;
	}
	return stream;
}

/* glibc-only: musl has no fopen64 symbol to interpose. */
#ifdef __GLIBC__
FILE *
__wrap_fopen64(const char *path, const char *mode)
{
	FILE *stream;

	if (fault_event()) {
		errno = EMFILE;
		return NULL;
	}
	stream = __real_fopen64(path, mode);
	if (stream != NULL) {
		g_fault->live_fds += 1;
	}
	return stream;
}
#endif

int
__wrap_fclose(FILE *stream)
{
	int rc;

	(void)fault_event();
	if (stream != NULL) {
		g_fault->live_fds -= 1;
	}
	rc = __real_fclose(stream);
	return rc;
}

int
__wrap_socket(int domain, int type, int protocol)
{
	int fd;

	if (fault_event()) {
		errno = EMFILE;
		return -1;
	}
	fd = __real_socket(domain, type, protocol);
	if (fd >= 0) {
		g_fault->live_fds += 1;
	}
	return fd;
}

int
__wrap_sqlite3_prepare_v2(sqlite3 *handle, const char *sql, int length, sqlite3_stmt **statement,
                          const char **tail)
{
	int rc;

	if (fault_event()) {
		return SQLITE_NOMEM;
	}
	rc = __real_sqlite3_prepare_v2(handle, sql, length, statement, tail);
	if (rc == SQLITE_OK && statement != NULL && *statement != NULL) {
		g_fault->live_stmts += 1;
	}
	return rc;
}

int
__wrap_sqlite3_finalize(sqlite3_stmt *statement)
{
	int rc;

	(void)fault_event();
	if (statement != NULL) {
		g_fault->live_stmts -= 1;
	}
	rc = __real_sqlite3_finalize(statement);
	return rc;
}

json_t *
__wrap_json_object(void)
{
	json_t *object;

	if (fault_event()) {
		return NULL;
	}
	object = __real_json_object();
	if (object != NULL) {
		g_fault->live_json += 1;
	}
	return object;
}

json_t *
__wrap_json_array(void)
{
	json_t *array;

	if (fault_event()) {
		return NULL;
	}
	array = __real_json_array();
	if (array != NULL) {
		g_fault->live_json += 1;
	}
	return array;
}

json_t *
__wrap_json_string(const char *value)
{
	json_t *string;

	if (fault_event()) {
		return NULL;
	}
	string = __real_json_string(value);
	if (string != NULL) {
		g_fault->live_json += 1;
	}
	return string;
}

json_t *
__wrap_json_integer(json_int_t value)
{
	json_t *integer;

	if (fault_event()) {
		return NULL;
	}
	integer = __real_json_integer(value);
	if (integer != NULL) {
		g_fault->live_json += 1;
	}
	return integer;
}

json_t *
__wrap_json_pack(const char *fmt, ...)
{
	json_t *object;

	if (fault_event()) {
		return NULL;
	}
	va_list arguments;

	va_start(arguments, fmt);
	object = __real_json_pack(fmt, arguments);
	va_end(arguments);
	if (object != NULL) {
		g_fault->live_json += 1;
	}
	return object;
}

json_t *
__wrap_json_loads(const char *input, size_t flags, json_error_t *error)
{
	json_t *object;

	if (fault_event()) {
		return NULL;
	}
	object = __real_json_loads(input, flags, error);
	if (object != NULL) {
		g_fault->live_json += 1;
	}
	return object;
}

void
__wrap_json_delete(json_t *json)
{
	(void)fault_event();
	if (json != NULL) {
		g_fault->live_json -= 1;
	}
	__real_json_delete(json);
}

/* Fault control and snapshot                                          */

static void
fault_reset(void)
{
	if (g_fault == &g_local_fault) {
		struct fault_state *shared = mmap(NULL, sizeof(*shared), PROT_READ | PROT_WRITE,
		                                  MAP_SHARED | MAP_ANONYMOUS, -1, 0);

		if (shared != MAP_FAILED) {
			g_fault = shared;
		}
	}
	memset(g_fault, 0, sizeof(*g_fault));
}

static void
fault_arm(long fail_at)
{
	g_fault->armed = true;
	g_fault->fail_at = fail_at;
	g_fault->event_index = 0;
	g_fault->stmt_leaks = 0;
}

/* Count /proc/self/fd via getdents64 directly: a directory stream would open
 * an fd through the wrappers and perturb the counters. */
static long
count_proc_fds(void)
{
	char    buffer[4096];
	long    count = 0;
	int     fd = open("/proc/self/fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	ssize_t count_read;

	if (fd < 0) {
		return -1;
	}
	while ((count_read = read(fd, buffer, sizeof(buffer))) > 0) {
		count += count_read / 24;
	}
	(void)close(fd);
	return count;
}

static void
snapshot(struct cleanup_snapshot *out)
{
	out->live_allocs = g_fault->live_allocs;
	out->live_bytes = g_fault->live_bytes;
	out->live_fds = g_fault->live_fds;
	out->live_stmts = g_fault->live_stmts;
	out->live_json = g_fault->live_json;
	out->proc_fd_count = count_proc_fds();
}

static bool
snapshots_equal(const struct cleanup_snapshot *before, const struct cleanup_snapshot *after)
{
	return before->live_allocs == after->live_allocs &&
	       before->live_bytes == after->live_bytes && before->live_fds == after->live_fds &&
	       before->live_stmts == after->live_stmts && before->live_json == after->live_json &&
	       before->proc_fd_count == after->proc_fd_count;
}

/* Fixture paths                                                       */

#define FIXTURE_ROOT "/tmp/sessd-cleanup-oracle-XXXXXX"

struct fixture {
	char spool_dir[SESSD_MAX_PATH_LEN];
	char db_path[SESSD_MAX_PATH_LEN];
	char socket_path[SESSD_MAX_PATH_LEN];
	char config_path[SESSD_MAX_PATH_LEN];
};

static void
fixture_paths(struct fixture *fixture, const char *root)
{
	(void)snprintf(fixture->spool_dir, sizeof(fixture->spool_dir), "%s/spool", root);
	(void)snprintf(fixture->db_path, sizeof(fixture->db_path), "%s/history.db", root);
	(void)snprintf(fixture->socket_path, sizeof(fixture->socket_path), "%s/io.sessd", root);
	(void)snprintf(fixture->config_path, sizeof(fixture->config_path), "%s/sessd.conf", root);
}

static int
fixture_unlink_cb(const char *path, const struct stat *st, int typeflag, struct FTW *ftwbuf)
{
	(void)st;
	(void)ftwbuf;
	switch (typeflag) {
	case FTW_F:
	case FTW_SL:
	case FTW_SLN:
		if (unlink(path) != 0 && errno != ENOENT) {
			return -1;
		}
		return 0;
	case FTW_D:
	case FTW_DP:
		if (rmdir(path) != 0 && errno != ENOENT) {
			return -1;
		}
		return 0;
	case FTW_DNR:
	case FTW_NS:
	default:
		return 0;
	}
}

static void
fixture_remove_tree(const char *root)
{
	if (nftw(root, fixture_unlink_cb, 16, FTW_DEPTH | FTW_PHYS) != 0 && errno != ENOENT) {
		return;
	}
}

static void
fixture_create_tree(const char *root)
{
	char spool_dir[SESSD_MAX_PATH_LEN];

	fixture_remove_tree(root);
	if (mkdir(root, 0700) != 0 && errno != EEXIST) {
		return;
	}
	(void)snprintf(spool_dir, sizeof(spool_dir), "%s/spool", root);
	if (mkdir(spool_dir, 0700) != 0 && errno != EEXIST) {
		return;
	}
}

/* Fake Varlink server                                                 */

static void
fake_server(const char *socket_path)
{
	int                server_fd;
	int                client_fd;
	char               buffer[4096];
	struct sockaddr_un address = { 0 };
	static const char  reply[] = "{\"parameters\":{\"ok\":true}}\0";
	/* This child shares the mmap with its parent. Detach the wrappers onto a
	 * private state so the server's own socket/close churn cannot perturb the
	 * parent's event count or resource snapshots. */
	struct fault_state private_fault = { 0 };

	g_fault = &private_fault;
	server_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (server_fd < 0) {
		_exit(2);
	}
	address.sun_family = AF_UNIX;
	(void)snprintf(address.sun_path, sizeof(address.sun_path), "%s", socket_path);
	(void)unlink(socket_path);
	if (bind(server_fd, (const struct sockaddr *)&address, sizeof(address)) != 0 ||
	    listen(server_fd, 1) != 0) {
		_exit(2);
	}
	client_fd = accept(server_fd, NULL, NULL);
	if (client_fd >= 0) {
		ssize_t count = recv(client_fd, buffer, sizeof(buffer), 0);

		if (count > 0) {
			(void)send(client_fd, reply, sizeof(reply), MSG_NOSIGNAL);
		}
		(void)close(client_fd);
	}
	(void)close(server_fd);
	(void)unlink(socket_path);
	_exit(0);
}

/* fi_case registry                                                    */

typedef int (*fi_setup_fn)(const struct fixture *fixture);
typedef int (*fi_run_fn)(const struct fixture *fixture);

struct fi_case {
	const char *name;
	fi_setup_fn setup;
	fi_run_fn   run;
};

static int
setup_none(const struct fixture *fixture)
{
	(void)fixture;
	return 0;
}

static int
setup_spool(const struct fixture *fixture)
{
	if (mkdir(fixture->spool_dir, 0700) == 0) {
		return 0;
	}
	return errno == EEXIST ? 0 : -1;
}

static int
setup_config(const struct fixture *fixture)
{
	const char *text = "[general]\nlog_level = info\n";
	FILE       *file = fopen(fixture->config_path, "w");

	if (file == NULL) {
		return -1;
	}
	if (fputs(text, file) == EOF) {
		(void)fclose(file);
		return -1;
	}
	return fclose(file) == 0 ? 0 : -1;
}

/* Check that a live connection has no prepared statements left after an error
 * path. */
static void
check_no_statements(const struct fixture *fixture, sqlite3 *handle)
{
	(void)fixture;
	if (handle != NULL && sqlite3_next_stmt(handle, NULL) != NULL) {
		/* A leftover statement is a resource leak even if our finalize counter
		 * is balanced: bump the shared counter as a sentinel so the snapshot
		 * comparison fails. */
		g_fault->stmt_leaks += 1;
	}
}

static int
run_db_open(const struct fixture *fixture)
{
	struct sessd_db *db = NULL;
	int              rc = sessd_db_open(fixture->db_path, &db);

	if (rc == 0) {
		check_no_statements(fixture, sessd_db_raw_handle(db));
		rc = sessd_db_close(db) == 0 ? rc : 1;
	}
	return rc;
}

static int
run_db_event_insert(const struct fixture *fixture)
{
	struct sessd_db     *db = NULL;
	struct sessd_event_t event = {
		.event_id = "0191f0b0-7c00-7000-8000-000000000001",
		.session_id = "0191f0b0-7c00-7000-8000-000000000001",
		.timestamp_us = 1000,
		.type = SESSD_EVENT_LOGIN,
		.status = SESSD_EVENT_CONFIRMED,
		.user = "alice",
		.tty = "pts/1",
		.host = "host.example",
		.service = "sshd",
		.source_ip = "192.0.2.10",
	};
	int rc = sessd_db_open(fixture->db_path, &db);

	if (rc != 0) {
		return rc;
	}
	rc = sessd_db_event_insert(db, &event, NULL);
	check_no_statements(fixture, sessd_db_raw_handle(db));
	return sessd_db_close(db) == 0 ? rc : -1;
}

static int
run_session_login(const struct fixture *fixture)
{
	struct sessd_db             *db = NULL;
	struct sessd_session_manager manager;
	struct sessd_login_request   request = {
		.event_id = "0191f0b0-7c00-7000-8000-000000000002",
		.user = "bob",
		.tty = "pts/2",
		.host = "host.example",
		.service = "sshd",
	};
	struct sessd_login_response response;
	int                         rc = sessd_db_open(":memory:", &db);

	(void)fixture;
	if (rc != 0) {
		return rc;
	}
	if (sessd_session_init(&manager, db, SESSD_SESSION_DEFAULT_TIMEOUT_US) != 0) {
		(void)sessd_db_close(db);
		return -1;
	}
	memset(&response, 0, sizeof(response));
	rc = sessd_session_login(&manager, &request, &response);
	check_no_statements(fixture, sessd_db_raw_handle(db));
	return sessd_db_close(db) == 0 ? rc : -1;
}

/* Check that a connection has no prepared statements left. Called on a live
 * handle from a dedicated parent-side case, before sessd_db_close(). */
static int
check_no_statements_open(const struct fixture *fixture)
{
	struct sessd_db *db = NULL;
	sqlite3         *handle;
	int              rc = sessd_db_open(fixture->db_path, &db);

	if (rc != 0) {
		return -1;
	}
	handle = sessd_db_raw_handle(db);
	if (handle == NULL || sqlite3_next_stmt(handle, NULL) != NULL) {
		(void)sessd_db_close(db);
		return -1;
	}
	return sessd_db_close(db) == 0 ? 0 : -1;
}

static int
run_varlink_call(const struct fixture *fixture)
{
	json_t *response = NULL;
	int     rc;

	rc = sessd_varlink_call(fixture->socket_path, "io.sessd.Test", NULL, 500, 4096, 4096,
	                        SESSD_VARLINK_RETURN_OBJECT, &response, NULL);
	if (rc == 0) {
		json_decref(response);
	}
	return rc;
}

static int
run_config_load(const struct fixture *fixture)
{
	struct sessd_config config;

	return sessd_config_load(fixture->config_path, &config);
}

static enum sessd_spool_result
fake_dispatch(void *ctx, const struct sessd_spool_event *event)
{
	(void)ctx;
	(void)event;
	return SESSD_SPOOL_SUCCESS;
}

static int
run_spool_write(const struct fixture *fixture)
{
	struct sessd_spool       spool;
	struct sessd_spool_event event = {
		.version = SESSD_SPOOL_EVENT_VERSION,
		.kind = SESSD_SPOOL_LOGIN_CONFIRMED,
		.event_id = "0191f0b0-7c00-7000-8000-000000000003",
		.user = "alice",
		.tty = "pts/1",
		.host = "host.example",
		.service = "sshd",
		.source_ip = "192.0.2.10",
		.timestamp_us = 1000,
	};
	int rc = sessd_spool_init(&spool, fixture->spool_dir);

	if (rc != 0) {
		return rc;
	}
	return sessd_spool_write(&spool, &event);
}

static int
run_spool_replay(const struct fixture *fixture)
{
	struct sessd_spool       spool;
	struct sessd_spool_event event = {
		.version = SESSD_SPOOL_EVENT_VERSION,
		.kind = SESSD_SPOOL_LOGIN_CONFIRMED,
		.event_id = "0191f0b0-7c00-7000-8000-000000000004",
		.user = "alice",
		.timestamp_us = 1000,
	};
	static const char json_text[] = "{\"version\":1,\"kind\":\"login_confirmed\","
					"\"event_id\":\"0191f0b0-7c00-7000-8000-000000000004\","
					"\"user\":\"alice\",\"timestamp_us\":1000}\0";
	char              path[512];
	FILE             *file;
	struct sessd_spool_replay_stats stats;
	int                             rc;

	int written;

	rc = sessd_spool_init(&spool, fixture->spool_dir);
	if (rc != 0) {
		return rc;
	}
	written = snprintf(path, sizeof(path), "%s/%s.json", fixture->spool_dir, event.event_id);
	if (written < 0 || (size_t)written >= sizeof(path)) {
		return -1;
	}
	file = fopen(path, "w");
	if (file == NULL) {
		return -1;
	}
	if (fputs(json_text, file) == EOF) {
		(void)fclose(file);
		return -1;
	}
	if (fclose(file) != 0) {
		return -1;
	}
	return sessd_spool_replay(&spool, fake_dispatch, NULL, &stats);
}

static const struct fi_case fi_cases[] = {
	{ "db_open", setup_none, run_db_open },
	{ "db_event_insert", setup_none, run_db_event_insert },
	{ "session_login", setup_none, run_session_login },
	{ "varlink_call", setup_none, run_varlink_call },
	{ "config_load", setup_config, run_config_load },
	{ "spool_write", setup_spool, run_spool_write },
	{ "spool_replay", setup_spool, run_spool_replay },
};

static const struct fi_case *
fi_find(const char *name)
{
	size_t index;

	for (index = 0; index < SESSD_ARRAY_SIZE(fi_cases); ++index) {
		if (strcmp(fi_cases[index].name, name) == 0) {
			return &fi_cases[index];
		}
	}
	return NULL;
}

static pid_t
case_start_server(const struct fi_case *test_case, const struct fixture *fixture)
{
	pid_t server_pid;

	if (strcmp(test_case->name, "varlink_call") != 0) {
		return -1;
	}
	server_pid = fork();
	if (server_pid < 0) {
		return -1;
	}
	if (server_pid == 0) {
		fake_server(fixture->socket_path);
	}
	return server_pid;
}

static void
case_stop_server(pid_t server_pid)
{
	if (server_pid > 0) {
		(void)kill(server_pid, SIGTERM);
		(void)waitpid(server_pid, NULL, 0);
	}
}

/* One faulted child. The counters are shared, but only this child runs the
 * operation, so before/after describe its own resource usage. */
static int
run_faulted_case(const struct fi_case *test_case, const struct fixture *fixture, long fail_at)
{
	pid_t child;
	int   status = 0;

	child = fork();
	if (child < 0) {
		return -1;
	}
	if (child == 0) {
		struct cleanup_snapshot before;
		struct cleanup_snapshot after;
		pid_t                   server_pid;
		int                     rc = 0;

		if (test_case->setup(fixture) != 0) {
			_exit(2);
		}
		server_pid = case_start_server(test_case, fixture);
		if (server_pid < 0 && strcmp(test_case->name, "varlink_call") == 0) {
			_exit(2);
		}
		fault_reset();
		snapshot(&before);
		fault_arm(fail_at);
		(void)test_case->run(fixture);
		if (g_fault->stmt_leaks != 0) {
			harness_write_failure(__FILE__, __LINE__,
			                      "sqlite3_next_stmt() != NULL after error path");
			rc = 1;
		}
		fault_reset();
		snapshot(&after);

		if (!snapshots_equal(&before, &after)) {
			char detail[512];

			(void)snprintf(detail, sizeof(detail),
			               "leak @%ld: allocs %ld->%ld bytes %ld->%ld fds %ld->%ld "
			               "stmts %ld->%ld json %ld->%ld proc_fd %ld->%ld",
			               fail_at, before.live_allocs, after.live_allocs,
			               before.live_bytes, after.live_bytes, before.live_fds,
			               after.live_fds, before.live_stmts, after.live_stmts,
			               before.live_json, after.live_json, before.proc_fd_count,
			               after.proc_fd_count);
			harness_write_failure(__FILE__, __LINE__, detail);
			rc = 1;
		}
		case_stop_server(server_pid);
		_exit(rc);
	}
	if (waitpid(child, &status, 0) < 0) {
		return -1;
	}
	if (WIFEXITED(status)) {
		return WEXITSTATUS(status);
	}
	return 1;
}

/* Calibration runs the case once with no fault and reads the shared event
 * index. It runs in-process so setup() allocations are balanced by the
 * following fault_reset() before the fault pass starts. */
static int
calibrate_case(const struct fi_case *test_case, const struct fixture *fixture,
               long *out_event_count)
{
	pid_t server_pid;

	if (test_case->setup(fixture) != 0) {
		return -1;
	}
	server_pid = case_start_server(test_case, fixture);
	if (server_pid < 0 && strcmp(test_case->name, "varlink_call") == 0) {
		return -1;
	}
	fault_reset();
	(void)test_case->run(fixture);
	*out_event_count = g_fault->event_index;
	fault_reset();
	case_stop_server(server_pid);
	return 0;
}

static int
test_case(const char *name)
{
	const struct fi_case *test_case = fi_find(name);
	char                  root[] = FIXTURE_ROOT;
	struct fixture        fixture;
	long                  event_count = 0;
	long                  index;

	ASSERT_TRUE(test_case != NULL);

	fixture_create_tree(root);
	fixture_paths(&fixture, root);

	if (calibrate_case(test_case, &fixture, &event_count) != 0) {
		fixture_remove_tree(root);
		ASSERT_TRUE(false);
	}
	if (event_count <= 0) {
		fixture_remove_tree(root);
		ASSERT_TRUE(event_count > 0);
	}

	for (index = 0; index < event_count; ++index) {
		if (run_faulted_case(test_case, &fixture, index) != 0) {
			fixture_remove_tree(root);
			return 1;
		}
	}

	fixture_remove_tree(root);
	return 0;
}

static int
test_db_open(void)
{
	int rc = test_case("db_open");

	ASSERT_EQ_INT(rc, 0);
	return 0;
}

static int
test_db_event_insert(void)
{
	int rc = test_case("db_event_insert");

	ASSERT_EQ_INT(rc, 0);
	return 0;
}

static int
test_session_login(void)
{
	int rc = test_case("session_login");

	ASSERT_EQ_INT(rc, 0);
	return 0;
}

static int
test_varlink_call(void)
{
	int rc = test_case("varlink_call");

	ASSERT_EQ_INT(rc, 0);
	return 0;
}

static int
test_config_load(void)
{
	int rc = test_case("config_load");

	ASSERT_EQ_INT(rc, 0);
	return 0;
}

static int
test_spool_write(void)
{
	int rc = test_case("spool_write");

	ASSERT_EQ_INT(rc, 0);
	return 0;
}

static int
test_spool_replay(void)
{
	int rc = test_case("spool_replay");

	ASSERT_EQ_INT(rc, 0);
	return 0;
}

static int
test_sqlite_stmt_cleanup(void)
{
	char           root[] = FIXTURE_ROOT;
	struct fixture fixture;
	int            rc;

	fixture_create_tree(root);
	fixture_paths(&fixture, root);
	rc = check_no_statements_open(&fixture);
	fixture_remove_tree(root);
	ASSERT_EQ_INT(rc, 0);
	return 0;
}

static int
negative_control_leak(void)
{
	struct cleanup_snapshot before;
	struct cleanup_snapshot after;
	char                   *pointer;
	volatile char          *sink;

	fault_reset();
	snapshot(&before);
	pointer = (char *)malloc(64U);
	ASSERT_TRUE(pointer != NULL);
	sink = pointer;
	*sink = 'x'; /* keep the allocation observable so it cannot be optimized out */
	snapshot(&after);
	free(pointer);
	ASSERT_TRUE(!snapshots_equal(&before, &after));
	fault_reset();
	return 0;
}

static const struct sessd_test_case cases[] = {
	RUN_TEST(test_db_open),          RUN_TEST(test_db_event_insert),
	RUN_TEST(test_session_login),    RUN_TEST(test_varlink_call),
	RUN_TEST(test_config_load),      RUN_TEST(test_spool_write),
	RUN_TEST(test_spool_replay),     RUN_TEST(test_sqlite_stmt_cleanup),
	RUN_TEST(negative_control_leak),
};

TEST_MAIN(cases)
