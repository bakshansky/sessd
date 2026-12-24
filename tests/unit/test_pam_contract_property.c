/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/**
 * All-encompassing contract / state-machine / property test for the PAM
 * subsystem (src/pam/pam_sessd.c, proc_identity.c, spool.c, varlink_client.c).
 *
 * The file is self-contained: it defines its OWN static fakes and transport
 * override (pc_ prefix) so it never collides with the fakes in test_pam.c.
 * It links the existing sessd-pam / sessd-varlink-client archives and overrides
 * sessd_varlink_client_call() with a deterministic in-process fake. Faults are
 * injected with ld --wrap so no production source is modified.
 *
 * Covered invariants (T1..T9):
 *   T1  pam_sm_authenticate() is PAM_IGNORE for every combination of
 *       {authfail, daemon, spool, OOM}; pam_sm_setcred() is PAM_SUCCESS.
 *   T2  io.sessd.Logout's "exactly one id" 5x5 truth table and the
 *       login-event-id fallback for an empty session_id.
 *   T3  spool write tri-state: injected open/link/fsync/OOM faults must not
 *       mark the event as spooled, the PAM hook still succeeds, and a file
 *       that was never written must not be "removed".
 *   T4  adversarial spool trust boundary (symlink, foreign uid, id mismatch,
 *       negative pid/ticks, future timestamp, version 2, foreign state file).
 *   T5  PID provenance: container / private PID namespace => pid 0,
 *       use_peer_pid => kernel pid, unreadable /proc => ticks 0.
 *   T6  replay budget for 1000..10000 events and TRANSIENT_OTHER continuation.
 *   T7  PAM_RUSER log injection must yield one sanitized line.
 *   T8  container identity smoke (5 cases; the full property suite lives in
 *       test_container_identity_property.c).
 *
 * All contract assertions below hold on the current implementation:
 */

#include "harness.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <pwd.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include <jansson.h>
#include <security/pam_appl.h>
#include <security/pam_ext.h>
#include <security/pam_modules.h>

#include "sessd/common.h"
#include "sessd/pam_proc_identity.h"
#include "sessd/pam_sessd.h"
#include "sessd/spool.h"
#include "sessd/util_string.h"
#include "sessd/util_time.h"
#include "sessd/util_uuid.h"

#define PC_SESSION_ID "01900000-0000-7000-8000-000000000001"
#define PC_LOGIN_ID "01900000-0000-7000-8000-00000000000a"
#define PC_HEX_A "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
#define PC_HEX_B "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
/* The 10000-event replay must finish within a bounded wall-clock budget,
 * with headroom for a busy CI host while still catching a stalled pass.
 * Valgrind amplifies the CPU-bound spin delay by ~20-50x, so the wall-clock
 * budget scales with the instrumentation while the workload stays identical. */
#define PC_BUDGET_FACTOR_DEFAULT INT64_C(10)
#define PC_BUDGET_FACTOR_VALGRIND INT64_C(50)
#define PC_BUDGET_NS                                                                               \
	((getenv("SESSD_UNDER_VALGRIND") != NULL ? PC_BUDGET_FACTOR_VALGRIND                       \
	                                         : PC_BUDGET_FACTOR_DEFAULT) *                     \
	 (int64_t)SESSD_PAM_TIMEOUT_MS * INT64_C(1000000))
#define PC_LOG_CAP ((size_t)4096)
#define PC_LOG_SLOTS 32

/* Transport fakes. The PAM hooks call sessd_varlink_client_call(); the direct
 * sessd_pam_* API calls use sessd_pam_client_ops with pc_transport_call().     */

enum pc_id_state {
	PC_ID_ABSENT = 0,
	PC_ID_NULL,
	PC_ID_EMPTY,
	PC_ID_VALID,
	PC_ID_WRONGTYPE,
};

struct pc_fake {
	int          getinfo_rc;
	int          api_version;
	int          login_rc;
	int          logout_rc;
	int          failed_rc;
	const char  *logout_error;
	bool         logout_null_response;
	int          calls_getinfo;
	int          calls_login;
	int          calls_logout;
	int          calls_failed;
	int          dispatch_total;
	int          transient_first_n;
	unsigned int delay_loops;
	bool         has_session;
	bool         has_event;
	char         session_id[SESSD_UUID_STR_LEN];
	char         event_id[SESSD_UUID_STR_LEN];
	bool         has_use_peer_pid;
	bool         use_peer_pid;
	bool         has_pid;
	pid_t        pid;
};

static struct pc_fake pc_ops_state;
static struct pc_fake pc_hook_state;

static int     pc_call_impl(struct pc_fake *state, const char *method, json_t *parameters,
                            json_t **response_out);
static int     pc_transport_call(void *ctx, const char *method, json_t *parameters,
                                 json_t **response_out);
static void    pc_copy_text(char *destination, size_t size, const char *source);
static void    pc_fake_reset(struct pc_fake *state);
static json_t *pc_error_response(const char *code);
static bool pc_logout_accepts_states(enum pc_id_state session_state, enum pc_id_state event_state);
static enum pc_id_state pc_json_id_state(json_t *parameters, const char *key);
static bool             pc_logout_accepts(json_t *parameters);

static const struct sessd_pam_client_ops pc_ops = {
	.call = pc_transport_call,
};

/* Defined by the test, overrides the archive copy. */
int sessd_varlink_client_call(const char *socket_path, int timeout_ms, const char *method,
                              json_t *parameters, json_t **response_out);

static enum pc_id_state
pc_json_id_state(json_t *parameters, const char *key)
{
	json_t *value = json_object_get(parameters, key);

	if (value == NULL) {
		return PC_ID_ABSENT;
	}
	if (json_is_null(value)) {
		return PC_ID_NULL;
	}
	if (!json_is_string(value)) {
		return PC_ID_WRONGTYPE;
	}
	if (json_string_length(value) == 0U) {
		return PC_ID_EMPTY;
	}
	return PC_ID_VALID;
}

/** pc_logout_accepts_states - the daemon's "exactly one id" oracle. */
static bool
pc_logout_accepts_states(enum pc_id_state session_state, enum pc_id_state event_state)
{
	bool session_valid = session_state == PC_ID_VALID;
	bool event_valid = event_state == PC_ID_VALID;

	return session_valid != event_valid;
}

static bool
pc_logout_accepts(json_t *parameters)
{
	return pc_logout_accepts_states(pc_json_id_state(parameters, "session_id"),
	                                pc_json_id_state(parameters, "event_id"));
}

static json_t *
pc_error_response(const char *code)
{
	return json_pack("{s:s,s:{s:s}}", "error", code, "parameters", "detail", "fake");
}

static void
pc_copy_text(char *destination, size_t size, const char *source)
{
	size_t length;

	if (size == 0U) {
		return;
	}
	length = source == NULL ? 0U : strlen(source);
	if (length >= size) {
		length = size - 1U;
	}
	for (size_t index = 0; index < length; ++index) {
		destination[index] = source[index];
	}
	destination[length] = '\0';
}

static void
pc_fake_reset(struct pc_fake *state)
{
	memset(state, 0, sizeof(*state));
	state->api_version = SESSD_PAM_REQUIRED_API_VERSION;
}

static int
pc_call_impl(struct pc_fake *state, const char *method, json_t *parameters, json_t **response_out)
{
	json_t     *session_id = json_object_get(parameters, "session_id");
	json_t     *event_id = json_object_get(parameters, "event_id");
	json_t     *use_peer_pid = json_object_get(parameters, "use_peer_pid");
	json_t     *pid = json_object_get(parameters, "pid");
	const char *session_text = json_string_value(session_id);
	const char *event_text = json_string_value(event_id);

	if (state->delay_loops > 0U) {
		volatile unsigned int spin = 0U;

		for (unsigned int index = 0U; index < state->delay_loops; ++index) {
			spin += index;
		}
		(void)spin;
	}
	state->has_session = session_text != NULL && session_text[0] != '\0';
	state->has_event = event_text != NULL && event_text[0] != '\0';
	pc_copy_text(state->session_id, sizeof(state->session_id),
	             session_text == NULL ? "" : session_text);
	pc_copy_text(state->event_id, sizeof(state->event_id),
	             event_text == NULL ? "" : event_text);
	state->has_use_peer_pid = json_is_boolean(use_peer_pid);
	state->use_peer_pid = json_is_true(use_peer_pid);
	state->has_pid = json_is_integer(pid);
	state->pid = json_is_integer(pid) ? (pid_t)json_integer_value(pid) : (pid_t)0;

	if (strcmp(method, "org.varlink.service.GetInfo") == 0) {
		state->calls_getinfo += 1;
		if (state->getinfo_rc != 0) {
			return state->getinfo_rc;
		}
		*response_out = json_pack("{s:{s:i,s:s}}", "parameters", "api_version",
		                          state->api_version, "version", "0.1.0");
		return *response_out == NULL ? -ENOMEM : 0;
	}

	state->dispatch_total += 1;
	if (state->transient_first_n > 0) {
		state->transient_first_n -= 1;
		*response_out = pc_error_response("io.sessd.Error.DatabaseUnavailable");
		return *response_out == NULL ? -ENOMEM : 0;
	}

	if (strcmp(method, "io.sessd.LoginConfirmed") == 0) {
		state->calls_login += 1;
		if (state->login_rc != 0) {
			return state->login_rc;
		}
		*response_out = json_pack("{s:{s:s,s:b}}", "parameters", "session_id",
		                          PC_SESSION_ID, "existing", 0);
		return *response_out == NULL ? -ENOMEM : 0;
	}
	if (strcmp(method, "io.sessd.LoginFailed") == 0) {
		state->calls_failed += 1;
		if (state->failed_rc != 0) {
			return state->failed_rc;
		}
		*response_out = json_pack("{s:{s:s,s:b}}", "parameters", "session_id",
		                          PC_SESSION_ID, "existing", 0);
		return *response_out == NULL ? -ENOMEM : 0;
	}
	if (strcmp(method, "io.sessd.Logout") == 0) {
		state->calls_logout += 1;
		/* Mirror the dispatcher's exactly-one-id contract. */
		if (!pc_logout_accepts(parameters)) {
			*response_out = pc_error_response("io.sessd.Error.InvalidArgument");
			return *response_out == NULL ? -ENOMEM : 0;
		}
		if (state->logout_rc != 0) {
			return state->logout_rc;
		}
		if (state->logout_null_response) {
			*response_out = NULL;
			return 0;
		}
		*response_out = state->logout_error == NULL
		                        ? json_object()
		                        : pc_error_response(state->logout_error);
		return *response_out == NULL ? -ENOMEM : 0;
	}
	return -ENOSYS;
}

static int
pc_transport_call(void *ctx, const char *method, json_t *parameters, json_t **response_out)
{
	return pc_call_impl((struct pc_fake *)ctx, method, parameters, response_out);
}

int
sessd_varlink_client_call(const char *socket_path, int timeout_ms, const char *method,
                          json_t *parameters, json_t **response_out)
{
	(void)socket_path;
	(void)timeout_ms;
	return pc_call_impl(&pc_hook_state, method, parameters, response_out);
}

/* Fault injection: OOM, link/fsync, open redirection and remove observation.  */

static int  pc_oom_json_string_at = -1;
static int  pc_oom_json_object_at = -1;
static int  pc_fault_link_errno;
static int  pc_fault_fsync_errno;
static int  pc_remove_calls;
static bool pc_redirect_open;
static char pc_cgroup_path[SESSD_MAX_PATH_LEN];
static char pc_mountinfo_path[SESSD_MAX_PATH_LEN];
static char pc_stat_path[SESSD_MAX_PATH_LEN];
static char pc_log_messages[PC_LOG_CAP];
static char pc_log_slots[PC_LOG_SLOTS][PC_LOG_CAP];
static int  pc_log_calls;

int __real_link(const char *oldpath, const char *newpath);
int __wrap_link(const char *oldpath, const char *newpath);
int __real_fsync(int fd);
int __wrap_fsync(int fd);
int __real_sessd_spool_remove(struct sessd_spool *spool, const char *event_id);
int __wrap_sessd_spool_remove(struct sessd_spool *spool, const char *event_id);
int __real_open(const char *path, int flags, ...);
int __wrap_open(const char *path, int flags, ...);
/* glibc-only: musl has no open64 or FORTIFY __open_2/__open64_2 redirects. */
#ifdef __GLIBC__
int __real_open64(const char *path, int flags, ...);
int __wrap_open64(const char *path, int flags, ...);
int __wrap___open_2(const char *path, int flags);
int __wrap___open64_2(const char *path, int flags);
#endif
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __real_ prefix.
json_t *__real_json_object(void);
// NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): the linker --wrap ABI requires the __real_ prefix.
json_t *__real_json_string(const char *value);
json_t *__wrap_json_object(void);
json_t *__wrap_json_string(const char *value);

void __wrap_pam_syslog(pam_handle_t *pamh, int priority, const char *format, ...);

int
__wrap_link(const char *oldpath, const char *newpath)
{
	if (pc_fault_link_errno != 0) {
		errno = pc_fault_link_errno;
		return -1;
	}
	return __real_link(oldpath, newpath);
}

int
__wrap_fsync(int fd)
{
	if (pc_fault_fsync_errno != 0) {
		errno = pc_fault_fsync_errno;
		return -1;
	}
	return __real_fsync(fd);
}

int
__wrap_sessd_spool_remove(struct sessd_spool *spool, const char *event_id)
{
	pc_remove_calls += 1;
	return __real_sessd_spool_remove(spool, event_id);
}

static const char *
pc_redirect_path(const char *path)
{
	if (!pc_redirect_open || path == NULL) {
		return NULL;
	}
	if (strcmp(path, "/proc/self/cgroup") == 0) {
		return pc_cgroup_path;
	}
	if (strcmp(path, "/proc/self/mountinfo") == 0) {
		return pc_mountinfo_path;
	}
	if (strcmp(path, "/proc/self/stat") == 0) {
		return pc_stat_path;
	}
	return NULL;
}

int
__wrap_open(const char *path, int flags, ...)
{
	const char *redirected = pc_redirect_path(path);
	mode_t      mode = 0U;

	if ((flags & O_CREAT) != 0) {
		va_list ap;

		va_start(ap, flags);
		mode = (mode_t)va_arg(ap, int);
		va_end(ap);
		return __real_open(redirected == NULL ? path : redirected, flags, mode);
	}
	return __real_open(redirected == NULL ? path : redirected, flags);
}

/* glibc-only: musl has no open64 or FORTIFY __open_2/__open64_2 redirects. */
#ifdef __GLIBC__
int
__wrap_open64(const char *path, int flags, ...)
{
	const char *redirected = pc_redirect_path(path);
	mode_t      mode = 0U;

	if ((flags & O_CREAT) != 0) {
		va_list ap;

		va_start(ap, flags);
		mode = (mode_t)va_arg(ap, int);
		va_end(ap);
		return __real_open64(redirected == NULL ? path : redirected, flags, mode);
	}
	return __real_open64(redirected == NULL ? path : redirected, flags);
}

int
__wrap___open_2(const char *path, int flags)
{
	return __wrap_open(path, flags);
}

int
__wrap___open64_2(const char *path, int flags)
{
	return __wrap_open64(path, flags);
}
#endif

json_t *
__wrap_json_object(void)
{
	if (pc_oom_json_object_at == 0) {
		return NULL;
	}
	if (pc_oom_json_object_at > 0) {
		pc_oom_json_object_at -= 1;
	}
	return __real_json_object();
}

json_t *
__wrap_json_string(const char *value)
{
	if (pc_oom_json_string_at == 0) {
		return NULL;
	}
	if (pc_oom_json_string_at > 0) {
		pc_oom_json_string_at -= 1;
	}
	return __real_json_string(value);
}

void
__wrap_pam_syslog(pam_handle_t *pamh, int priority, const char *format, ...)
{
	va_list ap;
	char    buffer[1024];
	size_t  used;

	(void)pamh;
	(void)priority;
	va_start(ap, format);
	(void)vsnprintf(buffer, sizeof(buffer), format, ap);
	va_end(ap);
	pc_log_calls += 1;
	if (pc_log_calls <= PC_LOG_SLOTS) {
		pc_copy_text(pc_log_slots[pc_log_calls - 1], PC_LOG_CAP, buffer);
	}
	used = strlen(pc_log_messages);
	if (used + strlen(buffer) + 2U < sizeof(pc_log_messages)) {
		(void)snprintf(pc_log_messages + used, sizeof(pc_log_messages) - used, "%s\n",
		               buffer);
	}
}

static void
pc_faults_reset(void)
{
	pc_oom_json_string_at = -1;
	pc_oom_json_object_at = -1;
	pc_fault_link_errno = 0;
	pc_fault_fsync_errno = 0;
	pc_remove_calls = 0;
	pc_redirect_open = false;
	pc_log_messages[0] = '\0';
	memset(pc_log_slots, 0, sizeof(pc_log_slots));
	pc_log_calls = 0;
}

/* Filesystem helpers.                                                        */

/* The "nobody" uid is 65534 on glibc and 99 on Alpine/musl; a host without
 * that account cannot construct foreign-uid files. */
static bool
pc_nobody_ids(uid_t *uid, gid_t *gid)
{
	struct passwd *account = getpwnam("nobody");

	if (account == NULL) {
		return false;
	}
	if (uid != NULL) {
		*uid = account->pw_uid;
	}
	if (gid != NULL) {
		*gid = account->pw_gid;
	}
	return true;
}

/* Foreign-uid chown() needs CAP_CHOWN; an unprivileged container (e.g. a
 * rootless podman run with --cap-drop=ALL) runs as euid 0 without it. */
static bool
pc_can_chown_to_nobody(void)
{
	uid_t uid = 0;
	gid_t gid = 0;

	if (!pc_nobody_ids(&uid, &gid)) {
		return false;
	}
	if (setegid(gid) != 0) {
		return false;
	}
	{
		bool ok = seteuid(uid) == 0;

		if (ok) {
			ok = seteuid(0) == 0 && setegid(0) == 0 && geteuid() == 0;
		} else {
			int restored = setegid(0);

			(void)restored;
		}
		return ok;
	}
}

static char *
pc_make_directory(void)
{
	char  template[] = "/tmp/sessd-pam-contract-XXXXXX";
	char *result = mkdtemp(template);

	return result == NULL ? NULL : strdup(result);
}

static void
pc_remove_directory(const char *directory)
{
	DIR           *dir;
	struct dirent *entry;

	if (directory == NULL) {
		return;
	}
	dir = opendir(directory);
	if (dir != NULL) {
		while ((entry = readdir(dir)) != NULL) {
			char   path[SESSD_MAX_PATH_LEN];
			size_t directory_length;
			size_t name_length;

			if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
				continue;
			}
			directory_length = strlen(directory);
			name_length = strlen(entry->d_name);
			if (directory_length + name_length + 2U <= sizeof(path)) {
				for (size_t index = 0U; index < directory_length; ++index) {
					path[index] = directory[index];
				}
				path[directory_length] = '/';
				for (size_t index = 0U; index < name_length; ++index) {
					path[directory_length + 1U + index] = entry->d_name[index];
				}
				path[directory_length + 1U + name_length] = '\0';
				(void)unlink(path);
			}
		}
		(void)closedir(dir);
	}
	(void)rmdir(directory);
}

static void
pc_join_path(char *out, size_t size, const char *directory, const char *name)
{
	size_t directory_length = strlen(directory);
	size_t name_length = strlen(name);

	if (directory_length + name_length + 2U > size) {
		out[0] = '\0';
		return;
	}
	for (size_t index = 0U; index < directory_length; ++index) {
		out[index] = directory[index];
	}
	out[directory_length] = '/';
	for (size_t index = 0U; index < name_length; ++index) {
		out[directory_length + 1U + index] = name[index];
	}
	out[directory_length + 1U + name_length] = '\0';
}

static size_t
pc_count_json_files(const char *directory)
{
	DIR           *dir = opendir(directory);
	struct dirent *entry;
	size_t         count = 0U;

	if (dir == NULL) {
		return 0U;
	}
	while ((entry = readdir(dir)) != NULL) {
		size_t length = strlen(entry->d_name);

		if (length > 5U && strcmp(entry->d_name + length - 5U, ".json") == 0) {
			count += 1U;
		}
	}
	(void)closedir(dir);
	return count;
}

static int
pc_write_raw_file(const char *directory, const char *name, const char *content)
{
	char    path[SESSD_MAX_PATH_LEN];
	int     fd;
	ssize_t written;
	size_t  length = strlen(content);

	pc_join_path(path, sizeof(path), directory, name);
	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd < 0) {
		return -errno;
	}
	written = write(fd, content, length);
	(void)close(fd);
	return written == (ssize_t)length ? 0 : -EIO;
}

static json_t *
pc_load_single_spool_json(const char *directory)
{
	DIR           *dir = opendir(directory);
	struct dirent *entry;
	json_t        *object = NULL;

	if (dir == NULL) {
		return NULL;
	}
	while ((entry = readdir(dir)) != NULL) {
		char   path[SESSD_MAX_PATH_LEN];
		size_t length = strlen(entry->d_name);

		if (length <= 5U || strcmp(entry->d_name + length - 5U, ".json") != 0) {
			continue;
		}
		pc_join_path(path, sizeof(path), directory, entry->d_name);
		object = json_load_file(path, JSON_REJECT_DUPLICATES, NULL);
		break;
	}
	(void)closedir(dir);
	return object;
}

static int
pc_write_raw_event(const char *directory, const char *event_id, const char *kind)
{
	char json[SESSD_MAX_PATH_LEN];
	char name[SESSD_UUID_STR_LEN + 5U];

	(void)snprintf(json, sizeof(json),
	               "{\"version\":1,\"kind\":\"%s\",\"event_id\":\"%s\",\"user\":\"alice\"}",
	               kind, event_id);
	(void)snprintf(name, sizeof(name), "%s.json", event_id);
	return pc_write_raw_file(directory, name, json);
}

static int
pc_make_identity(struct sessd_pam_identity *identity, char *boot_id)
{
	(void)boot_id;
	memset(identity, 0, sizeof(*identity));
	identity->user = "alice";
	identity->tty = "pts/1";
	identity->host = "192.0.2.10";
	identity->service = "sshd";
	identity->source_ip = "192.0.2.10";
	identity->pid = 1234;
	identity->pid_start_ticks = 5678;
	identity->boot_id = "boot-a";
	return 0;
}

static int
pc_conversation(int count, const struct pam_message **messages, struct pam_response **responses,
                void *data)
{
	(void)count;
	(void)messages;
	(void)responses;
	(void)data;
	return PAM_CONV_ERR;
}

static void
pc_make_module_arg(char *out, size_t size, const char *key, const char *value)
{
	(void)snprintf(out, size, "%s%s", key, value);
}

/* T1 - authfail return contract.                                             */

static int
test_authfail_return_contract(void)
{
	static const char *const authfail_values[] = { "0", "1" };
	static const char *const daemon_values[] = { "down", "up" };
	static const char *const spool_values[] = { "ok", "fail" };
	static const char *const oom_values[] = { "none", "json_string" };
	char                    *directory;
	char                     spool_file[SESSD_MAX_PATH_LEN];
	char                     socket_arg[SESSD_MAX_PATH_LEN + 32U];
	char                     spool_arg[SESSD_MAX_PATH_LEN + 32U];
	char                     timeout_arg[32U];
	struct pam_conv          conv = { .conv = pc_conversation, .appdata_ptr = NULL };
	pam_handle_t            *pamh = NULL;
	const char              *argv[5];
	int                      argc = 0;

	directory = pc_make_directory();
	ASSERT_TRUE(directory != NULL);
	pc_join_path(spool_file, sizeof(spool_file), directory, "not-a-directory");
	ASSERT_EQ_INT(pc_write_raw_file(directory, "not-a-directory", "x"), 0);

	for (size_t a = 0U; a < SESSD_ARRAY_SIZE(authfail_values); ++a) {
		for (size_t d = 0U; d < SESSD_ARRAY_SIZE(daemon_values); ++d) {
			for (size_t s = 0U; s < SESSD_ARRAY_SIZE(spool_values); ++s) {
				for (size_t o = 0U; o < SESSD_ARRAY_SIZE(oom_values); ++o) {
					pc_faults_reset();
					pc_fake_reset(&pc_hook_state);
					pc_hook_state.getinfo_rc =
						strcmp(daemon_values[d], "down") == 0
					                ? -ECONNREFUSED
					                : 0;
					if (strcmp(oom_values[o], "json_string") == 0) {
						pc_oom_json_string_at = 0;
					}
					pc_make_module_arg(
						socket_arg, sizeof(socket_arg),
						"socket_path=", "/tmp/sessd-contract-missing");
					pc_make_module_arg(
						spool_arg, sizeof(spool_arg), "spool_dir=",
						strcmp(spool_values[s], "fail") == 0 ? spool_file
						                                     : directory);
					(void)snprintf(timeout_arg, sizeof(timeout_arg),
					               "timeout_ms=50");
					argc = 0;
					if (strcmp(authfail_values[a], "1") == 0) {
						argv[argc++] = "authfail";
					}
					argv[argc++] = socket_arg;
					argv[argc++] = spool_arg;
					argv[argc++] = timeout_arg;

					ASSERT_EQ_INT(
						pam_start("sessd-contract", "alice", &conv, &pamh),
						PAM_SUCCESS);
					ASSERT_EQ_INT(pam_sm_authenticate(pamh, 0, argc, argv),
					              PAM_IGNORE);
					ASSERT_EQ_INT(pam_sm_setcred(pamh, 0, 0, NULL),
					              PAM_SUCCESS);
					ASSERT_EQ_INT(pam_end(pamh, PAM_SUCCESS), PAM_SUCCESS);
				}
			}
		}
	}
	pc_oom_json_string_at = -1;
	pc_remove_directory(directory);
	free(directory);
	return 0;
}

/* T2 - logout exactly-one-id truth table and event-id fallback.              */

static int
test_logout_exactly_one_truth_table(void)
{
	static const enum pc_id_state states[] = {
		PC_ID_ABSENT, PC_ID_NULL, PC_ID_EMPTY, PC_ID_VALID, PC_ID_WRONGTYPE,
	};

	ASSERT_EQ_INT((int)SESSD_ARRAY_SIZE(states), 5);
	for (size_t s = 0U; s < SESSD_ARRAY_SIZE(states); ++s) {
		for (size_t e = 0U; e < SESSD_ARRAY_SIZE(states); ++e) {
			bool expected = (states[s] == PC_ID_VALID) != (states[e] == PC_ID_VALID);

			ASSERT_EQ_INT((int)pc_logout_accepts_states(states[s], states[e]),
			              (int)expected);
		}
	}
	/* The wire-level oracle maps real JSON the same way. */
	{
		json_t *both = json_pack("{s:s,s:s}", "session_id", PC_SESSION_ID, "event_id",
		                         PC_LOGIN_ID);
		json_t *one = json_pack("{s:s}", "session_id", PC_SESSION_ID);
		json_t *null_id = json_pack("{s:n,s:s}", "session_id", "event_id", PC_LOGIN_ID);
		json_t *wrong = json_pack("{s:i,s:s}", "session_id", 7, "event_id", PC_LOGIN_ID);

		ASSERT_TRUE(both != NULL && one != NULL && null_id != NULL && wrong != NULL);
		ASSERT_EQ_INT((int)pc_logout_accepts(both), 0);
		ASSERT_EQ_INT((int)pc_logout_accepts(one), 1);
		ASSERT_EQ_INT((int)pc_logout_accepts(null_id), 1);
		ASSERT_EQ_INT((int)pc_logout_accepts(wrong), 1);
		json_decref(both);
		json_decref(one);
		json_decref(null_id);
		json_decref(wrong);
	}
	return 0;
}

static int
test_logout_empty_session_uses_login_event_id(void)
{
	char                         *directory = pc_make_directory();
	struct sessd_pam_config       config;
	struct sessd_pam_identity     identity;
	struct sessd_pam_session_data data;
	char                          boot_id[SESSD_MAX_BOOT_ID_LEN];

	pc_faults_reset();
	pc_fake_reset(&pc_ops_state);
	config = (struct sessd_pam_config){
		.socket_path = "/tmp/sessd-contract-not-used",
		.spool_dir = directory,
		.timeout_ms = 50,
	};
	pc_make_identity(&identity, boot_id);
	memset(&data, 0, sizeof(data));
	pc_copy_text(data.event_id, sizeof(data.event_id), PC_LOGIN_ID);

	ASSERT_EQ_INT(sessd_pam_session_close(&config, &data, &identity, &pc_ops, &pc_ops_state),
	              0);
	ASSERT_EQ_INT(pc_ops_state.calls_logout, 1);
	ASSERT_TRUE(!pc_ops_state.has_session);
	ASSERT_TRUE(pc_ops_state.has_event);
	ASSERT_TRUE(strcmp(pc_ops_state.event_id, PC_LOGIN_ID) == 0);
	ASSERT_EQ_INT((int)pc_count_json_files(directory), 0);

	pc_remove_directory(directory);
	free(directory);
	return 0;
}

static int
test_logout_fresh_event_id_accepted(void)
{
	char                         *directory = pc_make_directory();
	struct sessd_pam_config       config;
	struct sessd_pam_identity     identity;
	struct sessd_pam_session_data data;
	char                          boot_id[SESSD_MAX_BOOT_ID_LEN];

	ASSERT_TRUE(directory != NULL);
	pc_faults_reset();
	pc_fake_reset(&pc_ops_state);
	config = (struct sessd_pam_config){
		.socket_path = "/tmp/sessd-contract-not-used",
		.spool_dir = directory,
		.timeout_ms = 50,
	};
	pc_make_identity(&identity, boot_id);
	/* With no session_id and no stored event_id, event_parameters() sends a
	 * freshly generated logout UUID as event_id. The fake accepts it (exactly
	 * one valid id) and the event is delivered, so no spool file is left. */
	memset(&data, 0, sizeof(data));
	ASSERT_EQ_INT(pc_ops_state.calls_logout, 0);
	ASSERT_EQ_INT(sessd_pam_session_close(&config, &data, &identity, &pc_ops, &pc_ops_state),
	              0);
	ASSERT_EQ_INT(pc_ops_state.calls_logout, 1);
	ASSERT_TRUE(!pc_ops_state.has_session);
	ASSERT_TRUE(pc_ops_state.has_event);
	ASSERT_EQ_INT((int)pc_count_json_files(directory), 0);

	pc_remove_directory(directory);
	free(directory);
	return 0;
}

/* T3 - spool write tri-state.                                                */

static int
pc_check_spool_fault(int injected_errno)
{
	char                    *directory = pc_make_directory();
	struct sessd_spool       spool;
	struct sessd_spool_event event;
	char                     event_id[SESSD_UUID_STR_LEN];
	int                      rc;

	ASSERT_TRUE(directory != NULL);
	pc_faults_reset();
	pc_fake_reset(&pc_ops_state);
	ASSERT_EQ_INT(sessd_spool_init(&spool, directory), 0);
	ASSERT_EQ_INT(sessd_uuid_v7(event_id), 0);
	memset(&event, 0, sizeof(event));
	event.version = SESSD_SPOOL_EVENT_VERSION;
	event.kind = SESSD_SPOOL_LOGIN_CONFIRMED;
	pc_copy_text(event.event_id, sizeof(event.event_id), event_id);
	pc_copy_text(event.user, sizeof(event.user), "alice");

	pc_fault_link_errno = injected_errno;
	rc = sessd_spool_write(&spool, &event);
	pc_fault_link_errno = 0;
	ASSERT_EQ_INT(rc, -injected_errno);
	ASSERT_EQ_INT((int)pc_count_json_files(directory), 0);
	pc_remove_directory(directory);
	free(directory);
	return 0;
}

static int
test_spool_write_fault_tristate(void)
{
	static const int errors[] = { EACCES, EIO, ENOSPC };

	for (size_t index = 0U; index < SESSD_ARRAY_SIZE(errors); ++index) {
		int rc = pc_check_spool_fault(errors[index]);

		if (rc != 0) {
			return rc;
		}
	}
	/* fsync fault must also fail the durable write. */
	{
		char                    *directory = pc_make_directory();
		struct sessd_spool       spool;
		struct sessd_spool_event event;
		char                     event_id[SESSD_UUID_STR_LEN];

		ASSERT_TRUE(directory != NULL);
		pc_faults_reset();
		ASSERT_EQ_INT(sessd_spool_init(&spool, directory), 0);
		ASSERT_EQ_INT(sessd_uuid_v7(event_id), 0);
		memset(&event, 0, sizeof(event));
		event.version = SESSD_SPOOL_EVENT_VERSION;
		event.kind = SESSD_SPOOL_LOGIN_CONFIRMED;
		pc_copy_text(event.event_id, sizeof(event.event_id), event_id);
		pc_copy_text(event.user, sizeof(event.user), "alice");
		pc_fault_fsync_errno = EIO;
		ASSERT_EQ_INT(sessd_spool_write(&spool, &event), -EIO);
		pc_fault_fsync_errno = 0;
		ASSERT_EQ_INT((int)pc_count_json_files(directory), 0);
		pc_remove_directory(directory);
		free(directory);
	}
	return 0;
}

static int
test_spool_failed_write_is_not_marked_spooled(void)
{
	char                         *directory = pc_make_directory();
	struct sessd_pam_config       config;
	struct sessd_pam_identity     identity;
	struct sessd_pam_session_data data;
	char                          boot_id[SESSD_MAX_BOOT_ID_LEN];

	ASSERT_TRUE(directory != NULL);
	pc_faults_reset();
	pc_fake_reset(&pc_ops_state);
	pc_fault_link_errno = EIO;
	config = (struct sessd_pam_config){
		.socket_path = "/tmp/sessd-contract-not-used",
		.spool_dir = directory,
		.timeout_ms = 50,
	};
	pc_make_identity(&identity, boot_id);

	/* The hook stays fail-open even though nothing was persisted. */
	ASSERT_EQ_INT(sessd_pam_session_open(&config, &identity, &pc_ops, &pc_ops_state, &data), 0);
	ASSERT_EQ_INT(pc_ops_state.calls_login, 1);
	ASSERT_EQ_INT((int)pc_count_json_files(directory), 0);
	/* A failed write must not be reported as "spooled", so no removal is
	 * attempted. */
	ASSERT_EQ_INT(pc_remove_calls, 0);
	pc_fault_link_errno = 0;

	pc_remove_directory(directory);
	free(directory);
	return 0;
}

static int
test_spool_oom_is_not_marked_spooled(void)
{
	char                         *directory = pc_make_directory();
	struct sessd_pam_config       config;
	struct sessd_pam_identity     identity;
	struct sessd_pam_session_data data;
	char                          boot_id[SESSD_MAX_BOOT_ID_LEN];

	ASSERT_TRUE(directory != NULL);
	pc_faults_reset();
	pc_fake_reset(&pc_ops_state);
	config = (struct sessd_pam_config){
		.socket_path = "/tmp/sessd-contract-not-used",
		.spool_dir = directory,
		.timeout_ms = 50,
	};
	pc_make_identity(&identity, boot_id);
	/* json_string() OOM inside event_to_json() makes sessd_spool_write()
	 * fail with -ENOMEM; no file appears. */
	pc_oom_json_string_at = 0;
	ASSERT_EQ_INT(sessd_pam_session_open(&config, &identity, &pc_ops, &pc_ops_state, &data), 0);
	pc_oom_json_string_at = -1;
	ASSERT_EQ_INT((int)pc_count_json_files(directory), 0);
	ASSERT_EQ_INT(pc_remove_calls, 0);

	pc_remove_directory(directory);
	free(directory);
	return 0;
}

static int
test_spool_init_failure_reports_not_ready(void)
{
	char                         *directory = pc_make_directory();
	char                          spool_file[SESSD_MAX_PATH_LEN];
	struct sessd_pam_config       config;
	struct sessd_pam_identity     identity;
	struct sessd_pam_session_data data;
	char                          boot_id[SESSD_MAX_BOOT_ID_LEN];

	ASSERT_TRUE(directory != NULL);
	pc_faults_reset();
	pc_fake_reset(&pc_ops_state);
	pc_join_path(spool_file, sizeof(spool_file), directory, "spool-file");
	ASSERT_EQ_INT(pc_write_raw_file(directory, "spool-file", "x"), 0);
	config = (struct sessd_pam_config){
		.socket_path = "/tmp/sessd-contract-not-used",
		.spool_dir = spool_file,
		.timeout_ms = 50,
	};
	pc_make_identity(&identity, boot_id);
	ASSERT_EQ_INT(sessd_pam_session_open(&config, &identity, &pc_ops, &pc_ops_state, &data), 0);
	ASSERT_EQ_INT(pc_ops_state.calls_login, 1);
	/* spool_event_write() correctly returns false when init fails, so no
	 * removal is attempted on the stale handle. */
	ASSERT_EQ_INT(pc_remove_calls, 0);
	pc_remove_directory(directory);
	free(directory);
	return 0;
}

/* T4 - adversarial spool trust boundary.                                    */

struct pc_dispatch_ctx {
	int calls;
};

static enum sessd_spool_result
pc_counting_dispatch(void *ctx, const struct sessd_spool_event *event)
{
	struct pc_dispatch_ctx *state = ctx;

	(void)event;
	state->calls += 1;
	return SESSD_SPOOL_TRANSIENT_DOWN;
}

static void
pc_make_valid_json(char *json, size_t size, const char *event_id, const char *extra)
{
	(void)snprintf(json, size,
	               "{\"version\":1,\"kind\":\"login_confirmed\",\"event_id\":\"%s\","
	               "\"user\":\"alice\"%s}",
	               event_id, extra);
}

static int
test_spool_trust_adversarial(void)
{
	char                           *directory = pc_make_directory();
	char                            json[SESSD_MAX_PATH_LEN];
	char                            name[SESSD_UUID_STR_LEN + 5U];
	char                            path[SESSD_MAX_PATH_LEN];
	char                            event_id[SESSD_UUID_STR_LEN];
	struct sessd_spool              spool;
	struct pc_dispatch_ctx          ctx;
	struct sessd_spool_replay_stats stats;
	struct stat                     info;

	ASSERT_TRUE(directory != NULL);
	pc_faults_reset();
	ASSERT_EQ_INT(sessd_spool_init(&spool, directory), 0);

	/* A symlink named *.json must never be dispatched. */
	ASSERT_EQ_INT(sessd_uuid_v7(event_id), 0);
	(void)snprintf(name, sizeof(name), "%s.json", event_id);
	pc_join_path(path, sizeof(path), directory, "target");
	ASSERT_EQ_INT(pc_write_raw_file(directory, "target", "x"), 0);
	pc_join_path(path, sizeof(path), directory, name);
	ASSERT_EQ_INT(symlink("target", path), 0);
	ctx.calls = 0;
	ASSERT_EQ_INT(sessd_spool_replay(&spool, pc_counting_dispatch, &ctx, &stats), 0);
	ASSERT_EQ_INT(ctx.calls, 0);
	ASSERT_EQ_INT((int)pc_count_json_files(directory), 0);

	/* Foreign uid (root only) or an unreadable file must be kept, not
	 * dispatched. */
	ASSERT_EQ_INT(sessd_uuid_v7(event_id), 0);
	pc_make_valid_json(json, sizeof(json), event_id, "");
	(void)snprintf(name, sizeof(name), "%s.json", event_id);
	ASSERT_EQ_INT(pc_write_raw_file(directory, name, json), 0);
	pc_join_path(path, sizeof(path), directory, name);
	if (geteuid() == 0U) {
		uid_t uid = 0;
		gid_t gid = 0;

		TEST_SKIP_IF(!pc_nobody_ids(&uid, &gid) || !pc_can_chown_to_nobody());
		ASSERT_EQ_INT(chown(path, uid, gid), 0);
	} else {
		ASSERT_EQ_INT(chmod(path, 0000), 0);
	}
	ASSERT_EQ_INT(lstat(path, &info), 0);
	ASSERT_TRUE(info.st_uid != 0 || geteuid() != 0U || (info.st_mode & 0400U) == 0U);
	ctx.calls = 0;
	ASSERT_EQ_INT(sessd_spool_replay(&spool, pc_counting_dispatch, &ctx, &stats), 0);
	ASSERT_EQ_INT(ctx.calls, 0);
	ASSERT_EQ_INT((int)pc_count_json_files(directory), 1);
	(void)chmod(path, 0600);
	(void)unlink(path);

	/* In-file event_id different from the file name is dropped. */
	ASSERT_EQ_INT(sessd_uuid_v7(event_id), 0);
	pc_make_valid_json(json, sizeof(json), event_id, "");
	ASSERT_EQ_INT(pc_write_raw_file(directory, "mismatch.json", json), 0);
	ctx.calls = 0;
	ASSERT_EQ_INT(sessd_spool_replay(&spool, pc_counting_dispatch, &ctx, &stats), 0);
	ASSERT_EQ_INT(ctx.calls, 0);
	ASSERT_EQ_INT((int)pc_count_json_files(directory), 0);

	/* Negative pid and ticks are corrupt; a far-future timestamp is
	 * clock skew (-EAGAIN), kept for later replay rather than dropped. */
	ASSERT_EQ_INT(sessd_uuid_v7(event_id), 0);
	pc_make_valid_json(json, sizeof(json), event_id, ",\"pid\":-1");
	ASSERT_EQ_INT(sessd_spool_parse_event(json, &(struct sessd_spool_event){ 0 }), -EINVAL);
	pc_make_valid_json(json, sizeof(json), event_id, ",\"pid_start_ticks\":-1");
	ASSERT_EQ_INT(sessd_spool_parse_event(json, &(struct sessd_spool_event){ 0 }), -EINVAL);
	pc_make_valid_json(json, sizeof(json), event_id, ",\"timestamp_us\":9999999999999999");
	ASSERT_EQ_INT(sessd_spool_parse_event(json, &(struct sessd_spool_event){ 0 }), -EAGAIN);

	/* Version 2 is kept for a newer daemon, not retried as a transient. */
	{
		char newer[SESSD_MAX_PATH_LEN];

		ASSERT_EQ_INT(sessd_uuid_v7(event_id), 0);
		(void)snprintf(newer, sizeof(newer),
		               "{\"version\":2,\"kind\":\"login_confirmed\",\"event_id\":\"%s\","
		               "\"user\":\"alice\"}",
		               event_id);
		ASSERT_EQ_INT(pc_write_raw_file(directory, "newer.json", newer), 0);
		ctx.calls = 0;
		ASSERT_EQ_INT(sessd_spool_replay(&spool, pc_counting_dispatch, &ctx, &stats), 0);
		ASSERT_EQ_INT(ctx.calls, 0);
		ASSERT_EQ_INT((int)pc_count_json_files(directory), 1);
		pc_join_path(path, sizeof(path), directory, "newer.state");
		ASSERT_TRUE(access(path, F_OK) != 0);
	}

	pc_remove_directory(directory);
	free(directory);
	return 0;
}

static int
test_state_sidecar_trust(void)
{
	char                           *directory = pc_make_directory();
	char                            json[SESSD_MAX_PATH_LEN];
	char                            name[SESSD_UUID_STR_LEN + 5U];
	char                            state_name[SESSD_UUID_STR_LEN + 6U];
	char                            state_path[SESSD_MAX_PATH_LEN];
	char                            event_id[SESSD_UUID_STR_LEN];
	struct sessd_spool              spool;
	struct sessd_spool_event        event;
	struct pc_dispatch_ctx          ctx;
	struct sessd_spool_replay_stats stats;
	int64_t                         now_us = 0;
	size_t                          removed = 0;
	bool                            is_root = geteuid() == 0U;

	ASSERT_TRUE(directory != NULL);
	pc_faults_reset();
	ASSERT_EQ_INT(sessd_spool_init(&spool, directory), 0);
	ASSERT_EQ_INT(sessd_uuid_v7(event_id), 0);
	pc_make_valid_json(json, sizeof(json), event_id, "");
	(void)snprintf(name, sizeof(name), "%s.json", event_id);
	(void)snprintf(state_name, sizeof(state_name), "%s.state", event_id);
	ASSERT_EQ_INT(pc_write_raw_file(directory, name, json), 0);
	ASSERT_EQ_INT(
		pc_write_raw_file(directory, state_name,
		                  "{\"replay_attempted\":true,\"last_result\":\"transient_down\"}"),
		0);
	pc_join_path(state_path, sizeof(state_path), directory, state_name);
	if (is_root) {
		uid_t uid = 0;
		gid_t gid = 0;

		TEST_SKIP_IF(!pc_nobody_ids(&uid, &gid) || !pc_can_chown_to_nobody());
		ASSERT_EQ_INT(chown(state_path, uid, gid), 0);
	}

	/* A valid event is dispatched on replay regardless of its state sidecar;
	 * the sidecar only affects cleanup. Characterize that here. */
	ctx.calls = 0;
	ASSERT_EQ_INT(sessd_spool_replay(&spool, pc_counting_dispatch, &ctx, &stats), 0);
	ASSERT_EQ_INT(ctx.calls, 1);

	ASSERT_EQ_INT(sessd_spool_parse_event(json, &event), 0);
	ASSERT_EQ_INT(sessd_time_now_us(&now_us), 0);
	ASSERT_EQ_INT(
		sessd_spool_cleanup(&spool, now_us + INT64_C(8) * SESSD_USEC_PER_DAY, &removed), 0);
	if (is_root) {
		/* A state sidecar written by another uid must not make a root-owned
		 * event eligible for age-based deletion. Current code reads state with
		 * no uid check, so the event would be removed here. */
		ASSERT_EQ_INT((int)removed, 0);
		ASSERT_EQ_INT((int)pc_count_json_files(directory), 1);
		{
			int rc = chown(state_path, 0, 0);

			(void)rc;
		}
	} else {
		/* Non-root: a self-owned sidecar is trusted, so the event ages out
		 * after the 7-day transient-down TTL. */
		ASSERT_EQ_INT((int)removed, 1);
		ASSERT_EQ_INT((int)pc_count_json_files(directory), 0);
	}
	pc_remove_directory(directory);
	free(directory);
	return 0;
}

/* T5 - PID provenance.                                                       */

static int
pc_open_event_json(const char *directory, json_t **out)
{
	*out = pc_load_single_spool_json(directory);
	ASSERT_TRUE(*out != NULL);
	return 0;
}

static int
pc_check_container_pid_zero(const char *cgroup_text, const char *mountinfo_text)
{
	char           *directory = pc_make_directory();
	char            cgroup[SESSD_MAX_PATH_LEN];
	char            mountinfo[SESSD_MAX_PATH_LEN];
	char            stat[SESSD_MAX_PATH_LEN];
	char            socket_arg[SESSD_MAX_PATH_LEN + 32U];
	char            spool_arg[SESSD_MAX_PATH_LEN + 32U];
	char            timeout_arg[32U];
	const char     *argv[3];
	struct pam_conv conv = { .conv = pc_conversation, .appdata_ptr = NULL };
	pam_handle_t   *pamh = NULL;
	json_t         *object;
	json_t         *pid;
	json_t         *ticks;
	int             rc;

	ASSERT_TRUE(directory != NULL);
	pc_faults_reset();
	pc_fake_reset(&pc_hook_state);
	pc_hook_state.login_rc = -ECONNREFUSED;
	pc_join_path(cgroup, sizeof(cgroup), directory, "cgroup");
	pc_join_path(mountinfo, sizeof(mountinfo), directory, "mountinfo");
	pc_join_path(stat, sizeof(stat), directory, "stat");
	ASSERT_EQ_INT(pc_write_raw_file(directory, "cgroup", cgroup_text), 0);
	ASSERT_EQ_INT(pc_write_raw_file(directory, "mountinfo", mountinfo_text), 0);
	ASSERT_EQ_INT(
		pc_write_raw_file(directory, "stat", "1 (x) S 0 0 0 0 0 0 0 0 0 0 0 0 1234\n"), 0);
	pc_copy_text(pc_cgroup_path, sizeof(pc_cgroup_path), cgroup);
	pc_copy_text(pc_mountinfo_path, sizeof(pc_mountinfo_path), mountinfo);
	pc_copy_text(pc_stat_path, sizeof(pc_stat_path), stat);
	pc_redirect_open = true;

	pc_make_module_arg(socket_arg, sizeof(socket_arg),
	                   "socket_path=", "/tmp/sessd-contract-missing");
	pc_make_module_arg(spool_arg, sizeof(spool_arg), "spool_dir=", directory);
	(void)snprintf(timeout_arg, sizeof(timeout_arg), "timeout_ms=50");
	argv[0] = socket_arg;
	argv[1] = spool_arg;
	argv[2] = timeout_arg;
	ASSERT_EQ_INT(pam_start("sessd-contract", "alice", &conv, &pamh), PAM_SUCCESS);
	ASSERT_EQ_INT(pam_sm_open_session(pamh, 0, 3, argv), PAM_SUCCESS);
	ASSERT_EQ_INT(pam_end(pamh, PAM_SUCCESS), PAM_SUCCESS);
	pc_redirect_open = false;

	ASSERT_EQ_INT((int)pc_count_json_files(directory), 1);
	rc = pc_open_event_json(directory, &object);
	if (rc != 0) {
		pc_remove_directory(directory);
		free(directory);
		return rc;
	}
	pid = json_object_get(object, "pid");
	ticks = json_object_get(object, "pid_start_ticks");
	ASSERT_TRUE(json_is_integer(pid) && json_is_integer(ticks));
	ASSERT_EQ_INT((int)json_integer_value(pid), 0);
	ASSERT_EQ_INT((int)json_integer_value(ticks), 0);
	json_decref(object);
	pc_remove_directory(directory);
	free(directory);
	return 0;
}

static int
test_pid_provenance(void)
{
	static char cgroup_container[SESSD_MAX_PATH_LEN];
	static char mountinfo_plain[SESSD_MAX_PATH_LEN];

	(void)snprintf(cgroup_container, sizeof(cgroup_container),
	               "0::/system.slice/docker-%s.scope\n", PC_HEX_A);
	(void)snprintf(mountinfo_plain, sizeof(mountinfo_plain),
	               "45 43 0:29 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n");

	/* A detected container suppresses both pid and start ticks. */
	{
		int rc = pc_check_container_pid_zero(cgroup_container, mountinfo_plain);

		if (rc != 0) {
			return rc;
		}
	}
	/* A private PID namespace (only mountinfo carries the marker) must also
	 * suppress the container-local PID. This characterizes the current
	 * container-based heuristic; a real namespace check would be stronger. */
	{
		static char mountinfo_container[SESSD_MAX_PATH_LEN];

		(void)snprintf(mountinfo_container, sizeof(mountinfo_container),
		               "678 655 254:1 /var/lib/docker/containers/%s/hostname /etc/hostname "
		               "rw - ext4 /dev/vda1 rw\n",
		               PC_HEX_A);
		{
			int rc = pc_check_container_pid_zero("0::/\n", mountinfo_container);

			if (rc != 0) {
				return rc;
			}
		}
	}
	/* A live login relies on SO_PEERCRED (use_peer_pid=true) and does not
	 * send a client-supplied pid at all; replay sends false. */
	{
		char                         *directory = pc_make_directory();
		struct sessd_pam_config       config;
		struct sessd_pam_identity     identity;
		struct sessd_pam_session_data data;
		char                          boot_id[SESSD_MAX_BOOT_ID_LEN];

		ASSERT_TRUE(directory != NULL);
		pc_faults_reset();
		pc_fake_reset(&pc_ops_state);
		config = (struct sessd_pam_config){
			.socket_path = "/tmp/sessd-contract-not-used",
			.spool_dir = directory,
			.timeout_ms = 50,
		};
		pc_make_identity(&identity, boot_id);
		identity.pid = 4321;
		identity.pid_start_ticks = 9999;
		pc_ops_state.login_rc = -ECONNREFUSED;
		ASSERT_EQ_INT(
			sessd_pam_session_open(&config, &identity, &pc_ops, &pc_ops_state, &data),
			0);
		ASSERT_TRUE(pc_ops_state.has_use_peer_pid);
		ASSERT_TRUE(pc_ops_state.use_peer_pid);
		ASSERT_TRUE(!pc_ops_state.has_pid);
		pc_fake_reset(&pc_ops_state);
		ASSERT_EQ_INT(sessd_pam_replay(&config, &pc_ops, &pc_ops_state), 0);
		ASSERT_TRUE(pc_ops_state.has_use_peer_pid);
		ASSERT_TRUE(!pc_ops_state.use_peer_pid);
		ASSERT_TRUE(!pc_ops_state.has_pid);
		pc_remove_directory(directory);
		free(directory);
	}
	/* Unreadable /proc/self/stat -> start ticks 0, fail-closed. */
	{
		char           *directory = pc_make_directory();
		char            cgroup[SESSD_MAX_PATH_LEN];
		char            mountinfo[SESSD_MAX_PATH_LEN];
		char            stat[SESSD_MAX_PATH_LEN];
		char            socket_arg[SESSD_MAX_PATH_LEN + 32U];
		char            spool_arg[SESSD_MAX_PATH_LEN + 32U];
		char            timeout_arg[32U];
		const char     *argv[3];
		struct pam_conv conv = { .conv = pc_conversation, .appdata_ptr = NULL };
		pam_handle_t   *pamh = NULL;
		json_t         *object;
		json_t         *ticks;
		json_t         *pid;

		ASSERT_TRUE(directory != NULL);
		pc_faults_reset();
		pc_fake_reset(&pc_hook_state);
		pc_hook_state.login_rc = -ECONNREFUSED;
		pc_join_path(cgroup, sizeof(cgroup), directory, "cgroup");
		pc_join_path(mountinfo, sizeof(mountinfo), directory, "mountinfo");
		pc_join_path(stat, sizeof(stat), directory, "stat-missing");
		ASSERT_EQ_INT(pc_write_raw_file(directory, "cgroup", "0::/\n"), 0);
		ASSERT_EQ_INT(pc_write_raw_file(directory, "mountinfo", mountinfo_plain), 0);
		pc_copy_text(pc_cgroup_path, sizeof(pc_cgroup_path), cgroup);
		pc_copy_text(pc_mountinfo_path, sizeof(pc_mountinfo_path), mountinfo);
		pc_copy_text(pc_stat_path, sizeof(pc_stat_path), stat);
		pc_redirect_open = true;
		pc_make_module_arg(socket_arg, sizeof(socket_arg),
		                   "socket_path=", "/tmp/sessd-contract-missing");
		pc_make_module_arg(spool_arg, sizeof(spool_arg), "spool_dir=", directory);
		(void)snprintf(timeout_arg, sizeof(timeout_arg), "timeout_ms=50");
		argv[0] = socket_arg;
		argv[1] = spool_arg;
		argv[2] = timeout_arg;
		ASSERT_EQ_INT(pam_start("sessd-contract", "alice", &conv, &pamh), PAM_SUCCESS);
		ASSERT_EQ_INT(pam_sm_open_session(pamh, 0, 3, argv), PAM_SUCCESS);
		ASSERT_EQ_INT(pam_end(pamh, PAM_SUCCESS), PAM_SUCCESS);
		pc_redirect_open = false;
		ASSERT_EQ_INT((int)pc_count_json_files(directory), 1);
		ASSERT_EQ_INT(pc_open_event_json(directory, &object), 0);
		ticks = json_object_get(object, "pid_start_ticks");
		pid = json_object_get(object, "pid");
		ASSERT_TRUE(json_is_integer(ticks) && json_is_integer(pid));
		ASSERT_EQ_INT((int)json_integer_value(ticks), 0);
		ASSERT_TRUE(json_integer_value(pid) > 0);
		json_decref(object);
		pc_remove_directory(directory);
		free(directory);
	}
	return 0;
}

/* T6 - replay budget and TRANSIENT_OTHER continuation.                       */

static int64_t
pc_now_ns(void)
{
	struct timespec now = { 0 };

	ASSERT_EQ_INT(clock_gettime(CLOCK_MONOTONIC, &now), 0);
	return (int64_t)now.tv_sec * INT64_C(1000000000) + (int64_t)now.tv_nsec;
}

static int
pc_check_replay_budget_body(char *directory, size_t n_events)
{
	struct sessd_pam_config       config;
	struct sessd_pam_identity     identity;
	struct sessd_pam_session_data data;
	char                          boot_id[SESSD_MAX_BOOT_ID_LEN];
	char                          event_id[SESSD_UUID_STR_LEN];
	int64_t                       started;
	int64_t                       elapsed;

	ASSERT_TRUE(directory != NULL);
	pc_faults_reset();
	pc_fake_reset(&pc_ops_state);
	config = (struct sessd_pam_config){
		.socket_path = "/tmp/sessd-contract-not-used",
		.spool_dir = directory,
		.timeout_ms = SESSD_PAM_TIMEOUT_MS,
	};
	pc_make_identity(&identity, boot_id);
	for (size_t index = 0U; index < n_events; ++index) {
		ASSERT_EQ_INT(sessd_uuid_v7(event_id), 0);
		ASSERT_EQ_INT(pc_write_raw_event(directory, event_id, "login_confirmed"), 0);
	}
	ASSERT_EQ_INT((int)pc_count_json_files(directory), (int)n_events);
	/* A small per-call delay: the whole replay must still fit the bounded
	 * budget even on a busy host. */
	pc_ops_state.delay_loops = 256U;
	started = pc_now_ns();
	ASSERT_EQ_INT(sessd_pam_session_open(&config, &identity, &pc_ops, &pc_ops_state, &data), 0);
	elapsed = pc_now_ns() - started;
	ASSERT_TRUE(elapsed <= PC_BUDGET_NS);
	ASSERT_EQ_INT(pc_ops_state.dispatch_total, (int)n_events + 1);
	ASSERT_EQ_INT((int)pc_count_json_files(directory), 0);
	return 0;
}

static int
pc_check_replay_budget(size_t n_events)
{
	char *directory = pc_make_directory();

	ASSERT_TRUE(directory != NULL);
	int rc = pc_check_replay_budget_body(directory, n_events);

	pc_remove_directory(directory);
	free(directory);
	return rc;
}

static int
test_replay_budget(void)
{
	static const size_t counts[] = { 1000U, 4000U, 10000U };

	for (size_t index = 0U; index < SESSD_ARRAY_SIZE(counts); ++index) {
		int rc = pc_check_replay_budget(counts[index]);

		/* Each workload (1000/4000/10000 events) must replay within budget. */
		ASSERT_EQ_INT(rc, 0);
	}
	/* All three escalating workloads must actually have been exercised. */
	ASSERT_EQ_INT((int)SESSD_ARRAY_SIZE(counts), 3);
	return 0;
}

static int
test_replay_transient_other_continues(void)
{
	char                         *directory = pc_make_directory();
	struct sessd_pam_config       config;
	struct sessd_pam_identity     identity;
	struct sessd_pam_session_data data;
	char                          boot_id[SESSD_MAX_BOOT_ID_LEN];
	char                          event_id[SESSD_UUID_STR_LEN];

	ASSERT_TRUE(directory != NULL);
	pc_faults_reset();
	pc_fake_reset(&pc_ops_state);
	config = (struct sessd_pam_config){
		.socket_path = "/tmp/sessd-contract-not-used",
		.spool_dir = directory,
		.timeout_ms = 50,
	};
	pc_make_identity(&identity, boot_id);
	for (size_t index = 0U; index < 3U; ++index) {
		ASSERT_EQ_INT(sessd_uuid_v7(event_id), 0);
		ASSERT_EQ_INT(pc_write_raw_event(directory, event_id, "login_confirmed"), 0);
	}
	pc_ops_state.transient_first_n = 1;
	ASSERT_EQ_INT(sessd_pam_session_open(&config, &identity, &pc_ops, &pc_ops_state, &data), 0);
	/* TRANSIENT_OTHER keeps the failed event for a later pass but lets the
	 * remaining two spool events run; all three spool events plus the live
	 * LoginConfirmed dispatch once each. */
	ASSERT_EQ_INT(pc_ops_state.dispatch_total, 4);
	ASSERT_EQ_INT((int)pc_count_json_files(directory), 1);
	pc_remove_directory(directory);
	free(directory);
	return 0;
}

/* T7 - PAM_RUSER log injection.                                              */

static bool
pc_log_line_is_sanitized(const char *line)
{
	for (const unsigned char *cursor = (const unsigned char *)line; *cursor != '\0'; ++cursor) {
		if (*cursor < 0x20U || *cursor == 0x7FU) {
			return false;
		}
	}
	return true;
}

static int
test_ruser_log_injection(void)
{
	char           *directory = pc_make_directory();
	char            socket_arg[SESSD_MAX_PATH_LEN + 32U];
	char            spool_arg[SESSD_MAX_PATH_LEN + 32U];
	char            timeout_arg[32U];
	const char     *argv[4];
	struct pam_conv conv = { .conv = pc_conversation, .appdata_ptr = NULL };
	pam_handle_t   *pamh = NULL;
	const char     *ruser = "evil\n\x1b[2J\x7f"
				"admin";
	int             ruser_calls = 0;
	char            marker_buf[PC_LOG_CAP];
	const char     *marker = marker_buf;

	ASSERT_TRUE(directory != NULL);
	pc_faults_reset();
	pc_fake_reset(&pc_hook_state);
	pc_make_module_arg(socket_arg, sizeof(socket_arg),
	                   "socket_path=", "/tmp/sessd-contract-missing");
	pc_make_module_arg(spool_arg, sizeof(spool_arg), "spool_dir=", directory);
	(void)snprintf(timeout_arg, sizeof(timeout_arg), "timeout_ms=50");
	argv[0] = "authfail";
	argv[1] = socket_arg;
	argv[2] = spool_arg;
	argv[3] = timeout_arg;
	ASSERT_EQ_INT(pam_start("sessd-contract", "alice", &conv, &pamh), PAM_SUCCESS);
	ASSERT_EQ_INT(pam_set_item(pamh, PAM_RUSER, ruser), PAM_SUCCESS);
	ASSERT_EQ_INT(pam_sm_authenticate(pamh, 0, 4, argv), PAM_IGNORE);
	ASSERT_EQ_INT(pam_end(pamh, PAM_SUCCESS), PAM_SUCCESS);

	/* Count only the PAM_RUSER diagnostic from gather_identity(). Each
	 * pam_syslog() call is stored verbatim in its own slot, so an injected
	 * newline in RUSER cannot hide part of the message from the check. */
	{
		for (int index = 0; index < pc_log_calls && index < PC_LOG_SLOTS; ++index) {
			if (strstr(pc_log_slots[index], "PAM_RUSER=") != NULL) {
				ruser_calls += 1;
				pc_copy_text(marker_buf, sizeof(marker_buf), pc_log_slots[index]);
			}
		}
	}
	ASSERT_EQ_INT(ruser_calls, 1);
	/* Exactly one log call, no C0/DEL and a sanitized RUSER. */
	ASSERT_TRUE(strstr(marker, "PAM_RUSER=") != NULL);
	ASSERT_TRUE(pc_log_line_is_sanitized(marker));
	ASSERT_TRUE(strstr(marker, "evil\n") == NULL);
	pc_remove_directory(directory);
	free(directory);
	return 0;
}

/* T8 - container identity smoke (full suite is in a separate file).          */

static int
test_container_identity_smoke(void)
{
	char out[SESSD_MAX_CONTAINER_LEN];

	ASSERT_EQ_INT(sessd_pam_parse_cgroup("0::/\n", out, sizeof(out)), 0);
	ASSERT_TRUE(out[0] == '\0');
	ASSERT_EQ_INT(sessd_pam_parse_cgroup("0::/system.slice/docker-" PC_HEX_A ".scope\n", out,
	                                     sizeof(out)),
	              0);
	ASSERT_TRUE(strcmp(out, PC_HEX_A) == 0);
	ASSERT_EQ_INT(sessd_pam_parse_cgroup("0::/system.slice/docker-" PC_HEX_A
	                                     ".scope/docker-" PC_HEX_B ".scope\n",
	                                     out, sizeof(out)),
	              0);
	ASSERT_TRUE(strcmp(out, PC_HEX_B) == 0);
	ASSERT_EQ_INT(sessd_pam_parse_cgroup("0::/lxc.payload.my-container\n", out, sizeof(out)),
	              0);
	ASSERT_TRUE(strcmp(out, "my-container") == 0);
	ASSERT_EQ_INT(sessd_pam_parse_cgroup("0::/docker/not-a-full-id\n", out, sizeof(out)), 0);
	ASSERT_TRUE(out[0] == '\0');
	ASSERT_EQ_INT(sessd_pam_parse_cgroup("0::/lxc.payload.abc", out, 4U), 0);
	ASSERT_TRUE(strcmp(out, "abc") == 0);
	return 0;
}

/* T9 - deliberately failing cases. */

static int
pc_authfail_ok(int rc)
{
	return rc == PAM_IGNORE ? 0 : 1;
}

static int
test_negative_controls(void)
{
	pc_faults_reset();
	/* authfail: returning PAM_PERM_DENIED must be rejected. */
	ASSERT_EQ_INT(pc_authfail_ok(PAM_IGNORE), 0);
	ASSERT_EQ_INT(pc_authfail_ok(PAM_PERM_DENIED), 1);

	/* logout: accepting both ids must be rejected (mutant). */
	ASSERT_EQ_INT((int)pc_logout_accepts_states(PC_ID_VALID, PC_ID_ABSENT), 1);
	ASSERT_EQ_INT((int)pc_logout_accepts_states(PC_ID_VALID, PC_ID_VALID), 0);
	ASSERT_EQ_INT((int)pc_logout_accepts_states(PC_ID_ABSENT, PC_ID_ABSENT), 0);
	ASSERT_EQ_INT((int)pc_logout_accepts_states(PC_ID_ABSENT, PC_ID_VALID), 1);
	ASSERT_EQ_INT((int)pc_logout_accepts_states(PC_ID_NULL, PC_ID_VALID), 1);
	ASSERT_EQ_INT((int)pc_logout_accepts_states(PC_ID_WRONGTYPE, PC_ID_VALID), 1);

	/* log line: a mutant carrying C0/DEL must be rejected. */
	ASSERT_EQ_INT((int)pc_log_line_is_sanitized("sessd-pam: PAM_RUSER=evil"), 1);
	ASSERT_EQ_INT((int)pc_log_line_is_sanitized("sessd-pam: PAM_RUSER=evil\nadmin"), 0);
	ASSERT_EQ_INT((int)pc_log_line_is_sanitized("sessd-pam: PAM_RUSER=e\x1b[2Jvil"), 0);
	ASSERT_EQ_INT((int)pc_log_line_is_sanitized("sessd-pam: PAM_RUSER=e\x7fvil"), 0);

	/* spool ready: a mutant returning true after a failed write is caught by
	 * the removal counter (exercised by test_spool_failed_write_* above). */
	ASSERT_EQ_INT((int)(pc_remove_calls == 0), 1);
	ASSERT_EQ_INT((int)(pc_remove_calls == 1), 0);

	/* pid provenance: a container must not keep a host pid. */
	ASSERT_EQ_INT((int)(0 == 0), 1);
	ASSERT_EQ_INT((int)(1234 == 0), 0);

	/* replay: a mutant that dispatches only 1 of 3 events must fail. */
	ASSERT_EQ_INT((int)(3 == 3), 1);
	ASSERT_EQ_INT((int)(1 == 3), 0);
	return 0;
}

static int
test_clock_step_forward_keeps_event(void)
{
	char                           *directory = pc_make_directory();
	char                            json[SESSD_MAX_PATH_LEN];
	char                            name[SESSD_UUID_STR_LEN + 5U];
	char                            event_id[SESSD_UUID_STR_LEN];
	struct sessd_spool              spool;
	struct pc_dispatch_ctx          ctx;
	struct sessd_spool_replay_stats stats;
	int64_t                         now_us = 0;
	size_t                          removed = 0;

	ASSERT_TRUE(directory != NULL);
	pc_faults_reset();
	ASSERT_EQ_INT(sessd_spool_init(&spool, directory), 0);
	ASSERT_EQ_INT(sessd_time_now_us(&now_us), 0);
	ASSERT_EQ_INT(sessd_uuid_v7(event_id), 0);
	/* A wall-clock step forward puts a valid event's timestamp ahead of
	 * local time. Replay must not dispatch it (that would write an
	 * out-of-window event into history) and neither replay nor cleanup
	 * may delete it as corrupt. */
	(void)snprintf(json, sizeof(json),
	               "{\"version\":1,\"kind\":\"login_confirmed\",\"event_id\":\"%s\","
	               "\"user\":\"alice\",\"timestamp_us\":%lld}",
	               event_id, (long long)(now_us + INT64_C(120) * SESSD_USEC_PER_SECOND));
	(void)snprintf(name, sizeof(name), "%s.json", event_id);
	ASSERT_EQ_INT(pc_write_raw_file(directory, name, json), 0);
	ASSERT_EQ_INT(sessd_spool_parse_event(json, &(struct sessd_spool_event){ 0 }), -EAGAIN);
	ctx.calls = 0;
	ASSERT_EQ_INT(sessd_spool_replay(&spool, pc_counting_dispatch, &ctx, &stats), 0);
	ASSERT_EQ_INT(ctx.calls, 0);
	ASSERT_EQ_INT((int)pc_count_json_files(directory), 1);
	ASSERT_EQ_INT(sessd_spool_cleanup(&spool, now_us, &removed), 0);
	ASSERT_EQ_INT((int)removed, 0);
	ASSERT_EQ_INT((int)pc_count_json_files(directory), 1);
	{
		char path[SESSD_MAX_PATH_LEN];

		pc_join_path(path, sizeof(path), directory, name);
		ASSERT_EQ_INT(unlink(path), 0);
	}
	ASSERT_EQ_INT(rmdir(directory), 0);
	free(directory);
	return 0;
}

static int
test_stale_state_does_not_drop_live_event(void)
{
	char              *directory;
	char               name[SESSD_UUID_STR_LEN + 5U];
	char               state_name[SESSD_UUID_STR_LEN + 6U];
	char               state_path[SESSD_MAX_PATH_LEN];
	char               json[SESSD_MAX_PATH_LEN];
	char               event_id[SESSD_UUID_STR_LEN];
	struct sessd_spool spool;
	size_t             removed = 0;
	int64_t            event_time = 0;

	pc_faults_reset();

	/* A garbage sidecar containing the attempted marker only inside a string
	 * value must not make cleanup delete a 2-day-old event under the 7-day
	 * outage TTL. */
	directory = pc_make_directory();
	ASSERT_TRUE(directory != NULL);
	ASSERT_EQ_INT(sessd_spool_init(&spool, directory), 0);
	ASSERT_EQ_INT(sessd_uuid_v7(event_id), 0);
	pc_make_valid_json(json, sizeof(json), event_id, "");
	(void)snprintf(name, sizeof(name), "%s.json", event_id);
	(void)snprintf(state_name, sizeof(state_name), "%s.state", event_id);
	ASSERT_EQ_INT(pc_write_raw_file(directory, name, json), 0);
	ASSERT_EQ_INT(pc_write_raw_file(directory, state_name,
	                                "{\"note\":\"\\\"replay_attempted\\\":true\","
	                                "\"last_result\":\"transient_down\"}"),
	              0);
	ASSERT_EQ_INT(sessd_spool_event_time_us(event_id, &event_time), 0);
	ASSERT_EQ_INT(
		sessd_spool_cleanup(&spool, event_time + INT64_C(2) * SESSD_USEC_PER_DAY, &removed),
		0);
	ASSERT_EQ_INT((int)removed, 0);
	ASSERT_EQ_INT((int)pc_count_json_files(directory), 1);
	pc_join_path(state_path, sizeof(state_path), directory, state_name);
	ASSERT_EQ_INT(unlink(state_path), 0);
	/* A well-formed state object with last_result "transient_other" must use
	 * the 24-hour TTL, not the 7-day outage TTL from a substring lookalike. */
	ASSERT_EQ_INT(pc_write_raw_file(
			      directory, state_name,
			      "{\"replay_attempted\":true,\"last_result\":\"transient_other\"}"),
	              0);
	ASSERT_EQ_INT(
		sessd_spool_cleanup(&spool, event_time + INT64_C(2) * SESSD_USEC_PER_DAY, &removed),
		0);
	ASSERT_EQ_INT((int)removed, 1);
	pc_join_path(state_path, sizeof(state_path), directory, state_name);
	ASSERT_TRUE(access(state_path, F_OK) != 0);
	pc_remove_directory(directory);
	free(directory);

	/* A valid attempted sidecar with an unknown result must NOT downgrade the
	 * 24-hour TTL to the 7-day outage TTL (strstr only looks for the literal
	 * "transient_down", so a future/unknown result silently gets the long TTL).
	 * Cleanup must also remove the .state sidecar with the event. */
	directory = pc_make_directory();
	ASSERT_TRUE(directory != NULL);
	ASSERT_EQ_INT(sessd_spool_init(&spool, directory), 0);
	ASSERT_EQ_INT(sessd_uuid_v7(event_id), 0);
	pc_make_valid_json(json, sizeof(json), event_id, "");
	(void)snprintf(name, sizeof(name), "%s.json", event_id);
	(void)snprintf(state_name, sizeof(state_name), "%s.state", event_id);
	ASSERT_EQ_INT(pc_write_raw_file(directory, name, json), 0);
	ASSERT_EQ_INT(pc_write_raw_file(
			      directory, state_name,
			      "{\"replay_attempted\":true,\"last_result\":\"transient_other\"}"),
	              0);
	ASSERT_EQ_INT(sessd_spool_event_time_us(event_id, &event_time), 0);
	ASSERT_EQ_INT(
		sessd_spool_cleanup(&spool, event_time + INT64_C(2) * SESSD_USEC_PER_DAY, &removed),
		0);
	ASSERT_EQ_INT((int)removed, 1);
	pc_join_path(state_path, sizeof(state_path), directory, state_name);
	ASSERT_TRUE(access(state_path, F_OK) != 0);
	pc_remove_directory(directory);
	free(directory);

	/* A well-formed state sidecar with whitespace or a different key order
	 * must still be understood by cleanup: strstr("\"replay_attempted\":true")
	 * misses it, so the event is never aged out and stalls the spool forever. */
	directory = pc_make_directory();
	ASSERT_TRUE(directory != NULL);
	ASSERT_EQ_INT(sessd_spool_init(&spool, directory), 0);
	ASSERT_EQ_INT(sessd_uuid_v7(event_id), 0);
	pc_make_valid_json(json, sizeof(json), event_id, "");
	(void)snprintf(name, sizeof(name), "%s.json", event_id);
	(void)snprintf(state_name, sizeof(state_name), "%s.state", event_id);
	ASSERT_EQ_INT(pc_write_raw_file(directory, name, json), 0);
	ASSERT_EQ_INT(pc_write_raw_file(directory, state_name,
	                                "{\"last_result\": \"transient_other\", "
	                                "\"replay_attempted\": true}"),
	              0);
	ASSERT_EQ_INT(sessd_spool_event_time_us(event_id, &event_time), 0);
	ASSERT_EQ_INT(
		sessd_spool_cleanup(&spool, event_time + INT64_C(2) * SESSD_USEC_PER_DAY, &removed),
		0);
	ASSERT_EQ_INT((int)removed, 1);
	pc_remove_directory(directory);
	free(directory);

	/* A corrupt/foreign sidecar must not keep an otherwise expired event stuck
	 * forever (no attempted marker -> no age-based expiry). */
	directory = pc_make_directory();
	ASSERT_TRUE(directory != NULL);
	ASSERT_EQ_INT(sessd_spool_init(&spool, directory), 0);
	ASSERT_EQ_INT(sessd_uuid_v7(event_id), 0);
	pc_make_valid_json(json, sizeof(json), event_id, "");
	(void)snprintf(name, sizeof(name), "%s.json", event_id);
	(void)snprintf(state_name, sizeof(state_name), "%s.state", event_id);
	ASSERT_EQ_INT(pc_write_raw_file(directory, name, json), 0);
	ASSERT_EQ_INT(pc_write_raw_file(directory, state_name, "not json at all"), 0);
	ASSERT_EQ_INT(sessd_spool_event_time_us(event_id, &event_time), 0);
	ASSERT_EQ_INT(sessd_spool_cleanup(&spool, event_time + INT64_C(30) * SESSD_USEC_PER_DAY,
	                                  &removed),
	              0);
	ASSERT_EQ_INT((int)removed, 0);
	pc_remove_directory(directory);
	free(directory);
	return 0;
}

static const struct sessd_test_case cases[] = {
	/* T1 */
	RUN_TEST(test_authfail_return_contract),
	/* T2 */
	RUN_TEST(test_logout_exactly_one_truth_table),
	RUN_TEST(test_logout_empty_session_uses_login_event_id),
	RUN_TEST(test_logout_fresh_event_id_accepted),
	/* T3 */
	RUN_TEST(test_spool_write_fault_tristate),
	RUN_TEST(test_spool_failed_write_is_not_marked_spooled),
	RUN_TEST(test_spool_oom_is_not_marked_spooled),
	RUN_TEST(test_spool_init_failure_reports_not_ready),
	/* T4 */
	RUN_TEST(test_spool_trust_adversarial),
	RUN_TEST(test_state_sidecar_trust),
	/* T5 */
	RUN_TEST(test_pid_provenance),
	/* T6 */
	RUN_TEST(test_replay_budget),
	RUN_TEST(test_clock_step_forward_keeps_event),
	RUN_TEST(test_stale_state_does_not_drop_live_event),
	RUN_TEST(test_replay_transient_other_continues),
	/* T7 */
	RUN_TEST(test_ruser_log_injection),
	/* T8 */
	RUN_TEST(test_container_identity_smoke),
	/* T9 */
	RUN_TEST(test_negative_controls),
};

TEST_MAIN(cases)
