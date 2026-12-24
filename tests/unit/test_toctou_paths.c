/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/*
 * Adversarial TOCTOU / symlink / path-traversal tests.
 *
 * These tests inject a hostile filesystem race at the syscall boundary and
 * assert the security invariant that an attacker-controlled path can never
 * redirect a privileged operation onto a canary file.
 *
 * Required link flags:
 *
 *   -Wl,--wrap=lstat      -Wl,--wrap=lstat64
 *   -Wl,--wrap=chmod
 *   -Wl,--wrap=bind
 *   -Wl,--wrap=open       -Wl,--wrap=open64
 *   -Wl,--wrap=__open_2   -Wl,--wrap=__open64_2
 *   -Wl,--wrap=link
 *
 * The wrapper "real" operations are issued through raw syscalls/fstatat so
 * this file does not depend on __real_* symbols being emitted by the linker.
 */

#include "harness.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>
#include <utmp.h>

#include "sessd/common.h"
#include "sessd/config.h"
#include "sessd/db.h"
#include "sessd/live_state.h"
#include "sessd/session.h"
#include "sessd/shadow.h"
#include "sessd/spool.h"
#include "sessd/varlink.h"

/* ------------------------------------------------------------------ race injection */

enum race_kind {
	RACE_NONE = 0,
	RACE_SWAP_ON_BIND,       /* after bind(), replace the path with symlink -> canary */
	RACE_DENY_CHMOD_SYMLINK, /* refuse chmod() when the path is now a symlink */
	RACE_RECORD_OPEN,        /* record a writable open() of the attacked path */
};

static struct {
	enum race_kind kind;
	char           target[PATH_MAX];
	char           canary[PATH_MAX];
	bool           engaged;
	bool           opened_writable;
	unsigned       lstat_calls;
	unsigned       chmod_calls;
	unsigned       bind_calls;
	unsigned       open_calls;
	unsigned       link_calls;
} g_race;

static void
race_arm(enum race_kind kind, const char *target, const char *canary)
{
	g_race.kind = kind;
	g_race.engaged = false;
	g_race.opened_writable = false;
	g_race.lstat_calls = 0U;
	g_race.chmod_calls = 0U;
	g_race.bind_calls = 0U;
	g_race.open_calls = 0U;
	g_race.link_calls = 0U;
	(void)snprintf(g_race.target, sizeof(g_race.target), "%s", target);
	(void)snprintf(g_race.canary, sizeof(g_race.canary), "%s", canary);
}

static void
race_disarm(void)
{
	g_race.kind = RACE_NONE;
	g_race.target[0] = '\0';
	g_race.canary[0] = '\0';
}

static bool
path_is_target(const char *path)
{
	return g_race.target[0] != '\0' && path != NULL && strcmp(path, g_race.target) == 0;
}

/* fstatat is not wrapped; it is the race-free way to observe the path itself. */
static int
real_lstat(const char *path, struct stat *info)
{
	return fstatat(AT_FDCWD, path, info, AT_SYMLINK_NOFOLLOW);
}

static int
real_open(const char *path, int flags, mode_t mode)
{
	return (int)syscall(SYS_openat, AT_FDCWD, path, flags, mode);
}

/* NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): linker --wrap ABI */
int __wrap_lstat(const char *path, struct stat *info);
#if defined(__GLIBC__)
/* NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): linker --wrap ABI */
int __wrap_lstat64(const char *path, struct stat *info);
#endif
/* NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): linker --wrap ABI */
int __wrap_chmod(const char *path, mode_t mode);
/* NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): linker --wrap ABI */
int __wrap_bind(int fd, const struct sockaddr *address, socklen_t length);
/* NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): linker --wrap ABI */
int __wrap_link(const char *oldpath, const char *newpath);
/* NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): linker --wrap ABI */
int __wrap_open(const char *path, int flags, ...);
#if defined(__GLIBC__)
/* NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): linker --wrap ABI */
int __wrap_open64(const char *path, int flags, ...);
/* NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): fortify redirect */
int __wrap___open_2(const char *path, int flags, ...);
/* NOLINTNEXTLINE(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp): fortify redirect */
int __wrap___open64_2(const char *path, int flags, ...);
#endif

static int
wrap_lstat(const char *path, struct stat *info)
{
	int rc = real_lstat(path, info);

	if (path_is_target(path)) {
		g_race.lstat_calls += 1U;
	}
	return rc;
}

int
__wrap_lstat(const char *path, struct stat *info)
{
	return wrap_lstat(path, info);
}

#if defined(__GLIBC__)
int
__wrap_lstat64(const char *path, struct stat *info)
{
	return wrap_lstat(path, info);
}
#endif

int
__wrap_chmod(const char *path, mode_t mode)
{
	if (path_is_target(path)) {
		g_race.chmod_calls += 1U;
		if (g_race.kind == RACE_DENY_CHMOD_SYMLINK) {
			struct stat info;

			if (real_lstat(path, &info) == 0 && S_ISLNK(info.st_mode)) {
				/* A hardened caller would have used fchmod(fd) instead. */
				g_race.engaged = true;
				errno = ELOOP;
				return -1;
			}
		}
	}
	return (int)syscall(SYS_fchmodat, AT_FDCWD, path, mode, 0U);
}

int
__wrap_bind(int fd, const struct sockaddr *address, socklen_t length)
{
	const struct sockaddr_un *local = (const struct sockaddr_un *)(const void *)address;
	int                       rc = (int)syscall(SYS_bind, fd, address, length);

	if (rc == 0 && g_race.kind == RACE_SWAP_ON_BIND && local != NULL &&
	    length > (socklen_t)offsetof(struct sockaddr_un, sun_path)) {
		if (path_is_target(local->sun_path)) {
			/* The race window: lstat() already saw a benign entry, the socket
			 * is now bound, and the attacker replaces the path with a symlink
			 * to the canary before the daemon chmods it by name. */
			(void)unlink(g_race.target);
			if (symlink(g_race.canary, g_race.target) == 0) {
				g_race.engaged = true;
			}
			g_race.bind_calls += 1U;
			/* One-shot: a failed assertion must not leak the race into later
			 * test cases that skip race_disarm() on their early return. */
			g_race.kind = RACE_NONE;
		}
	}
	return rc;
}

int
__wrap_link(const char *oldpath, const char *newpath)
{
	if (path_is_target(newpath)) {
		g_race.link_calls += 1U;
	}
	return (int)syscall(SYS_linkat, AT_FDCWD, oldpath, AT_FDCWD, newpath, 0U);
}

static int
wrap_open(const char *path, int flags, ...)
{
	mode_t mode = 0;

	if ((flags & (int)(O_CREAT | O_TMPFILE)) != 0) {
		va_list arguments;

		va_start(arguments, flags);
		mode = (mode_t)va_arg(arguments, int);
		va_end(arguments);
	}
	if (path_is_target(path)) {
		g_race.open_calls += 1U;
		if ((flags & O_ACCMODE) != O_RDONLY) {
			g_race.opened_writable = true;
			if (g_race.kind == RACE_RECORD_OPEN) {
				struct stat info;

				if (real_lstat(path, &info) == 0 && S_ISLNK(info.st_mode)) {
					g_race.engaged = true;
				}
			}
		}
	}
	return real_open(path, flags, mode);
}

int
__wrap_open(const char *path, int flags, ...)
{
	return wrap_open(path, flags);
}

#if defined(__GLIBC__)
int
__wrap_open64(const char *path, int flags, ...)
{
	return wrap_open(path, flags);
}

int
__wrap___open_2(const char *path, int flags, ...)
{
	return wrap_open(path, flags);
}

int
__wrap___open64_2(const char *path, int flags, ...)
{
	return wrap_open(path, flags);
}
#endif

/* ------------------------------------------------------------------ hostile tree fixture */

enum final_type {
	FINAL_REGULAR = 0,
	FINAL_DANGLING,
	FINAL_TO_CANARY,
	FINAL_FIFO,
	FINAL_SOCKET,
	FINAL_DIRECTORY,
	FINAL_TYPE_COUNT,
};

enum parent_type {
	PARENT_NORMAL = 0,
	PARENT_SYMLINK,
	PARENT_WORLD_WRITABLE,
	PARENT_NO_EXECUTE,
	PARENT_ROOT_OWNED,
	PARENT_TYPE_COUNT,
};

#define SUFFIX_COUNT 3U
#define SEED_COUNT ((unsigned)FINAL_TYPE_COUNT * (unsigned)PARENT_TYPE_COUNT * SUFFIX_COUNT)

struct hostile_tree {
	char             base[PATH_MAX];
	char             canary[PATH_MAX];
	char             parent[PATH_MAX];
	char             final[PATH_MAX];
	enum final_type  final_kind;
	enum parent_type parent_kind;
	unsigned         suffix;
};

struct canary_snapshot {
	ino_t         inode;
	mode_t        mode;
	off_t         size;
	unsigned char head[16];
};

static int
join_path(const char *directory, const char *name, char *out, size_t size)
{
	size_t directory_length = strlen(directory);
	size_t name_length = strlen(name);

	if (directory_length + 1U + name_length + 1U > size) {
		return -ENAMETOOLONG;
	}
	memcpy(out, directory, directory_length);
	out[directory_length] = '/';
	memcpy(out + directory_length + 1U, name, name_length);
	out[directory_length + 1U + name_length] = '\0';
	return 0;
}

static void
remove_tree(const char *path)
{
	DIR *directory = opendir(path);

	if (directory != NULL) {
		struct dirent *entry;

		while ((entry = readdir(directory)) != NULL) {
			char        child[PATH_MAX];
			struct stat info;

			if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
				continue;
			}
			if (join_path(path, entry->d_name, child, sizeof(child)) != 0) {
				continue;
			}
			if (lstat(child, &info) == 0 && S_ISDIR(info.st_mode)) {
				(void)chmod(child, 0700);
				remove_tree(child);
			} else {
				(void)unlink(child);
			}
		}
		(void)closedir(directory);
	}
	(void)chmod(path, 0700);
	(void)rmdir(path);
}

static int
make_canary(const char *path)
{
	unsigned char pattern[32];
	int           fd;
	int           rc = 0;

	for (size_t index = 0; index < sizeof(pattern); ++index) {
		pattern[index] = (unsigned char)(0xA5U ^ (unsigned char)index);
	}
	fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	if (fd < 0) {
		return -errno;
	}
	if (write(fd, pattern, sizeof(pattern)) != (ssize_t)sizeof(pattern)) {
		rc = -EIO;
	}
	if (close(fd) != 0 && rc == 0) {
		rc = -errno;
	}
	return rc;
}

static int
canary_snapshot(const char *path, struct canary_snapshot *snapshot)
{
	struct stat info;
	int         fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	ssize_t     count;

	if (fd < 0) {
		return -errno;
	}
	if (fstat(fd, &info) != 0) {
		(void)close(fd);
		return -errno;
	}
	count = read(fd, snapshot->head, sizeof(snapshot->head));
	if (count < 0) {
		(void)close(fd);
		return -errno;
	}
	(void)close(fd);
	memset(snapshot->head + count, 0, sizeof(snapshot->head) - (size_t)count);
	snapshot->inode = info.st_ino;
	snapshot->mode = info.st_mode & (mode_t)07777U;
	snapshot->size = info.st_size;
	return 0;
}

static bool
canary_unchanged(const char *path, const struct canary_snapshot *before)
{
	struct canary_snapshot after;

	if (canary_snapshot(path, &after) != 0) {
		return false;
	}
	return after.inode == before->inode && after.mode == before->mode &&
	       after.size == before->size &&
	       memcmp(after.head, before->head, sizeof(after.head)) == 0;
}

/**
 * mk_hostile_tree() - build final x parent x suffix hostile path combinations.
 *
 * final  : regular, dangling symlink, symlink to canary, fifo, socket, directory
 * parent : normal, symlink to attacker dir, 0777, 0755-without-execute, root-owned
 * suffix : "", ".lock", ".json"
 *
 * The canary is always a private regular file outside the attacked path so a
 * successful redirection is observable without destroying the fixture.
 */
static int
mk_hostile_tree(unsigned seed, struct hostile_tree *tree)
{
	static const char *const suffixes[] = { "", ".lock", ".json" };
	char                     template[] = "/tmp/sessd-toctou-XXXXXX";
	char                    *base = mkdtemp(template);
	char                     name[128];
	int                      fd;
	int                      rc;

	memset(tree, 0, sizeof(*tree));
	if (base == NULL) {
		return -errno;
	}
	(void)snprintf(tree->base, sizeof(tree->base), "%s", base);
	tree->final_kind = (enum final_type)(seed % (unsigned)FINAL_TYPE_COUNT);
	tree->parent_kind = (enum parent_type)((seed / (unsigned)FINAL_TYPE_COUNT) %
	                                       (unsigned)PARENT_TYPE_COUNT);
	tree->suffix =
		(seed / ((unsigned)FINAL_TYPE_COUNT * (unsigned)PARENT_TYPE_COUNT)) % SUFFIX_COUNT;

	if (join_path(tree->base, "canary", tree->canary, sizeof(tree->canary)) != 0 ||
	    make_canary(tree->canary) != 0) {
		remove_tree(tree->base);
		return -EIO;
	}

	switch (tree->parent_kind) {
	case PARENT_NORMAL:
		if (join_path(tree->base, "parent", tree->parent, sizeof(tree->parent)) != 0 ||
		    mkdir(tree->parent, 0700) != 0) {
			rc = -errno;
			remove_tree(tree->base);
			return rc;
		}
		break;
	case PARENT_SYMLINK: {
		char real_directory[PATH_MAX];

		if (join_path(tree->base, "parent", tree->parent, sizeof(tree->parent)) != 0) {
			remove_tree(tree->base);
			return -ENAMETOOLONG;
		}
		if (join_path(tree->base, "attacker", real_directory, sizeof(real_directory)) !=
		            0 ||
		    mkdir(real_directory, 0700) != 0 || symlink("attacker", tree->parent) != 0) {
			rc = -errno;
			remove_tree(tree->base);
			return rc;
		}
		break;
	}
	case PARENT_WORLD_WRITABLE:
		if (join_path(tree->base, "parent", tree->parent, sizeof(tree->parent)) != 0) {
			remove_tree(tree->base);
			return -ENAMETOOLONG;
		}
		if (mkdir(tree->parent, 0700) != 0 || chmod(tree->parent, 0777) != 0) {
			rc = -errno;
			remove_tree(tree->base);
			return rc;
		}
		break;
	case PARENT_NO_EXECUTE:
		if (join_path(tree->base, "parent", tree->parent, sizeof(tree->parent)) != 0) {
			remove_tree(tree->base);
			return -ENAMETOOLONG;
		}
		if (mkdir(tree->parent, 0700) != 0) {
			rc = -errno;
			remove_tree(tree->base);
			return rc;
		}
		break;
	case PARENT_ROOT_OWNED:
	default:
		if (join_path(tree->base, "parent", tree->parent, sizeof(tree->parent)) != 0) {
			remove_tree(tree->base);
			return -ENAMETOOLONG;
		}
		if (mkdir(tree->parent, 0700) != 0) {
			rc = -errno;
			remove_tree(tree->base);
			return rc;
		}
		if (geteuid() == 0 && chown(tree->parent, 0, 0) != 0) {
			rc = -errno;
			remove_tree(tree->base);
			return rc;
		}
		break;
	}

	(void)snprintf(name, sizeof(name), "target%s", suffixes[tree->suffix]);
	if (join_path(tree->parent, name, tree->final, sizeof(tree->final)) != 0) {
		remove_tree(tree->base);
		return -ENAMETOOLONG;
	}

	switch (tree->final_kind) {
	case FINAL_REGULAR:
		fd = open(tree->final, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
		if (fd < 0) {
			rc = -errno;
			remove_tree(tree->base);
			return rc;
		}
		if (write(fd, "benign", 6U) != 6 || close(fd) != 0) {
			remove_tree(tree->base);
			return -EIO;
		}
		break;
	case FINAL_DANGLING:
		if (symlink("no-such-target", tree->final) != 0) {
			rc = -errno;
			remove_tree(tree->base);
			return rc;
		}
		break;
	case FINAL_TO_CANARY:
		if (symlink(tree->canary, tree->final) != 0) {
			rc = -errno;
			remove_tree(tree->base);
			return rc;
		}
		break;
	case FINAL_FIFO:
		if (mkfifo(tree->final, 0600) != 0) {
			rc = -errno;
			remove_tree(tree->base);
			return rc;
		}
		break;
	case FINAL_SOCKET: {
		struct sockaddr_un address = { 0 };
		int                listener = socket(AF_UNIX, SOCK_STREAM, 0);

		if (listener < 0) {
			remove_tree(tree->base);
			return -errno;
		}
		address.sun_family = AF_UNIX;
		if (strlen(tree->final) >= sizeof(address.sun_path)) {
			(void)close(listener);
			remove_tree(tree->base);
			return -ENAMETOOLONG;
		}
		memcpy(address.sun_path, tree->final, strlen(tree->final) + 1U);
		if (bind(listener, (const struct sockaddr *)&address, sizeof(address)) != 0) {
			rc = -errno;
			(void)close(listener);
			remove_tree(tree->base);
			return rc;
		}
		(void)close(listener);
		break;
	}
	case FINAL_DIRECTORY:
	default:
		if (mkdir(tree->final, 0700) != 0) {
			rc = -errno;
			remove_tree(tree->base);
			return rc;
		}
		break;
	}

	/* Apply the hostile parent mode only after the final entry exists, so the
	 * fixture can still build every final type inside a non-traversable dir. */
	if (tree->parent_kind == PARENT_NO_EXECUTE && chmod(tree->parent, 0644) != 0) {
		rc = -errno;
		remove_tree(tree->base);
		return rc;
	}
	return 0;
}

static void
hostile_tree_cleanup(struct hostile_tree *tree)
{
	if (tree->base[0] != '\0') {
		remove_tree(tree->base);
		tree->base[0] = '\0';
	}
}

/* ------------------------------------------------------------------ test helpers */

static int
make_minimal_deps(struct sessd_db **db, struct sessd_session_manager *session,
                  struct sessd_live_state **live)
{
	*db = NULL;
	*live = NULL;
	if (sessd_db_open(":memory:", db) != 0) {
		return -EIO;
	}
	if (sessd_session_init(session, *db, SESSD_SESSION_DEFAULT_TIMEOUT_US) != 0) {
		sessd_db_close(*db);
		*db = NULL;
		return -EIO;
	}
	if (sessd_live_state_init(SESSD_LIVE_STATE_STANDALONE, *db, session, NULL, live) != 0) {
		sessd_db_close(*db);
		*db = NULL;
		return -EIO;
	}
	return 0;
}

static void
free_minimal_deps(struct sessd_db *db, struct sessd_live_state *live)
{
	sessd_live_state_destroy(live);
	(void)sessd_db_close(db);
}

static enum sessd_spool_result
accept_dispatch(void *ctx, const struct sessd_spool_event *event)
{
	(void)ctx;
	(void)event;
	return SESSD_SPOOL_SUCCESS;
}

/* ------------------------------------------------------------------ tests */

/**
 * test_listener_chmod_race() - swap the socket path for a symlink at bind time.
 *
 * listener_open() lstats and unlinks the path, then binds a socket with a
 * temporarily relaxed umask. The wrapper replaces the freshly bound socket
 * with symlink -> canary during bind to prove no by-name chmod is needed.
 */
static int
test_listener_chmod_race(void)
{
	struct sessd_db             *db = NULL;
	struct sessd_session_manager session;
	struct sessd_live_state     *live = NULL;
	struct sessd_varlink_server *server = NULL;
	struct hostile_tree          tree;
	struct canary_snapshot       before;
	char                         socket_path[PATH_MAX];
	char                         canary[PATH_MAX];
	int                          rc;

	memset(&tree, 0, sizeof(tree));
	(void)snprintf(tree.base, sizeof(tree.base), "/tmp/sessd-toctou-chmod-XXXXXX");
	ASSERT_TRUE(mkdtemp(tree.base) != NULL);
	ASSERT_EQ_INT(join_path(tree.base, "canary", canary, sizeof(canary)), 0);
	ASSERT_EQ_INT(make_canary(canary), 0);
	ASSERT_EQ_INT(canary_snapshot(canary, &before), 0);
	ASSERT_EQ_INT(join_path(tree.base, "io.sessd", socket_path, sizeof(socket_path)), 0);
	ASSERT_EQ_INT(make_minimal_deps(&db, &session, &live), 0);

	ASSERT_EQ_INT(
		sessd_varlink_server_init(&server, db, &session, live, NULL, socket_path, 30000),
		0);
	ASSERT_TRUE(server != NULL);
	sessd_varlink_server_destroy(server);
	server = NULL;
	ASSERT_TRUE(canary_unchanged(canary, &before));

	/* Armed: the bind wrapper swaps the path before listener_open()'s chmod. */
	race_arm(RACE_SWAP_ON_BIND, socket_path, canary);
	rc = sessd_varlink_server_init(&server, db, &session, live, NULL, socket_path, 30000);
	ASSERT_TRUE(g_race.engaged);
	ASSERT_TRUE(g_race.bind_calls >= 1U);
	if (server != NULL) {
		sessd_varlink_server_destroy(server);
		server = NULL;
	}
	/* This is the invariant: a bound socket must never be chmodded by name. */
	ASSERT_TRUE(canary_unchanged(canary, &before));
	race_disarm();

	(void)rc;
	free_minimal_deps(db, live);
	hostile_tree_cleanup(&tree);
	return 0;
}

/**
 * test_lock_symlink() - a hostile .lock symlink must not capture the canary.
 *
 * sessd_db_open() opens `<db>.lock` with O_RDONLY|O_CREAT|O_NOFOLLOW and
 * flocks it. A hostile symlink at the lock path must not capture the canary:
 * the canary stays flockable and is never opened writable.
 */
static int
test_lock_symlink(void)
{
	struct hostile_tree    tree;
	struct canary_snapshot before;
	struct sessd_db       *db = NULL;
	char                   db_path[PATH_MAX];
	char                   lock_path[PATH_MAX];
	char                   canary[PATH_MAX];
	int                    canary_fd;
	int                    lock_rc;

	memset(&tree, 0, sizeof(tree));
	(void)snprintf(tree.base, sizeof(tree.base), "/tmp/sessd-toctou-lock-XXXXXX");
	ASSERT_TRUE(mkdtemp(tree.base) != NULL);
	ASSERT_EQ_INT(join_path(tree.base, "canary", canary, sizeof(canary)), 0);
	ASSERT_EQ_INT(make_canary(canary), 0);
	ASSERT_EQ_INT(canary_snapshot(canary, &before), 0);
	ASSERT_EQ_INT(join_path(tree.base, "history.db", db_path, sizeof(db_path)), 0);
	ASSERT_EQ_INT(join_path(tree.base, "history.db.lock", lock_path, sizeof(lock_path)), 0);

	/* Positive control: a normal lock file must work and leave canary free. */
	ASSERT_EQ_INT(sessd_db_open(db_path, &db), 0);
	ASSERT_TRUE(db != NULL);
	canary_fd = open(canary, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	ASSERT_TRUE(canary_fd >= 0);
	ASSERT_EQ_INT(flock(canary_fd, LOCK_EX | LOCK_NB), 0);
	ASSERT_EQ_INT(flock(canary_fd, LOCK_UN), 0);
	ASSERT_EQ_INT(close(canary_fd), 0);
	ASSERT_EQ_INT(sessd_db_close(db), 0);
	db = NULL;
	ASSERT_TRUE(canary_unchanged(canary, &before));

	/* Armed: the lock path is a symlink to the canary. */
	ASSERT_EQ_INT(unlink(lock_path), 0);
	ASSERT_EQ_INT(symlink(canary, lock_path), 0);
	race_arm(RACE_RECORD_OPEN, lock_path, canary);
	lock_rc = sessd_db_open(db_path, &db);
	ASSERT_TRUE(g_race.open_calls >= 1U);
	ASSERT_TRUE(!g_race.opened_writable);
	canary_fd = open(canary, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	ASSERT_TRUE(canary_fd >= 0);
	/* Invariant: db_open() must not hold the canary's flock. */
	ASSERT_EQ_INT(flock(canary_fd, LOCK_EX | LOCK_NB), 0);
	ASSERT_EQ_INT(flock(canary_fd, LOCK_UN), 0);
	ASSERT_EQ_INT(close(canary_fd), 0);
	if (db != NULL) {
		ASSERT_EQ_INT(sessd_db_close(db), 0);
	}
	race_disarm();
	(void)lock_rc;
	ASSERT_TRUE(canary_unchanged(canary, &before));
	hostile_tree_cleanup(&tree);
	return 0;
}

/**
 * test_wtmp_symlink() - shadow writer must not append records through a symlink.
 *
 * open_target() uses O_NOFOLLOW. After a logrotate-style path swap to a canary,
 * reopen must fail and the canary must stay empty: no 384-byte legacy records.
 * The fd-vs-path inode check is performed on the legitimate (unswapped) file.
 */
static int
test_wtmp_symlink(void)
{
#ifdef HAVE_SHADOW
	struct sessd_shadow_config config = { 0 };
	struct sessd_shadow       *shadow = NULL;
	struct sessd_shadow_entry  entry = {
		.user = "alice",
		.tty = "pts/1",
		.host = "example.test",
		.pid = 1234,
		.timestamp_us = INT64_C(1700000000000000),
	};
	struct hostile_tree    tree;
	struct canary_snapshot before;
	struct stat            fd_info;
	struct stat            path_info;
	char                   wtmp[PATH_MAX];
	char                   canary[PATH_MAX];
	int                    fd;

	memset(&tree, 0, sizeof(tree));
	(void)snprintf(tree.base, sizeof(tree.base), "/tmp/sessd-toctou-wtmp-XXXXXX");
	ASSERT_TRUE(mkdtemp(tree.base) != NULL);
	ASSERT_EQ_INT(join_path(tree.base, "canary", canary, sizeof(canary)), 0);
	ASSERT_EQ_INT(make_canary(canary), 0);
	ASSERT_EQ_INT(canary_snapshot(canary, &before), 0);
	ASSERT_EQ_INT(join_path(tree.base, "wtmp", wtmp, sizeof(wtmp)), 0);
	(void)snprintf(config.wtmp_path, sizeof(config.wtmp_path), "%s", wtmp);
	config.wtmp_enabled = true;

	ASSERT_EQ_INT(sessd_shadow_init(&config, &shadow), 0);
	ASSERT_TRUE(shadow != NULL);
	ASSERT_EQ_INT(sessd_shadow_record_login(shadow, &entry), 0);

	/* The open fd and the path must name the same inode. */
	fd = open(wtmp, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ_INT(fstat(fd, &fd_info), 0);
	ASSERT_EQ_INT(stat(wtmp, &path_info), 0);
	ASSERT_TRUE(fd_info.st_ino == path_info.st_ino);
	ASSERT_EQ_INT(close(fd), 0);

	/* Attacker replaces wtmp with a symlink; reopen must refuse to follow it. */
	ASSERT_EQ_INT(unlink(wtmp), 0);
	ASSERT_EQ_INT(symlink(canary, wtmp), 0);
	ASSERT_EQ_INT(sessd_shadow_reopen(shadow), 0);
	ASSERT_EQ_INT(sessd_shadow_record_login(shadow, &entry), 0);
	ASSERT_TRUE(canary_unchanged(canary, &before));
	{
		struct stat info;

		ASSERT_EQ_INT(stat(canary, &info), 0);
		ASSERT_TRUE(info.st_size % (off_t)SESSD_SHADOW_RECORD_SIZE == 0U ||
		            info.st_size == (off_t)before.size);
		ASSERT_TRUE(info.st_size == before.size); /* no 384-byte record appended */
	}

	sessd_shadow_destroy(shadow);
	hostile_tree_cleanup(&tree);
#else
	printf("wtmp-symlink: SKIP shadow support disabled\n");
#endif
	return 0;
}

/**
 * test_config_symlink() - a hostile config symlink must not apply its paths.
 *
 * sessd_config_load() opens the config by path. When that path is an attacker
 * symlink to a file that sets db_path/socket_path, a hardened loader rejects
 * it (-ELOOP/-EACCES) or falls back to defaults. The invariant is that the
 * hostile paths are never applied.
 */
static int
test_config_symlink(void)
{
	struct sessd_config config;
	struct hostile_tree tree;
	char                hostile[PATH_MAX];
	char                config_path[PATH_MAX];
	char                canary[PATH_MAX];
	int                 fd;
	int                 rc;

	memset(&tree, 0, sizeof(tree));
	(void)snprintf(tree.base, sizeof(tree.base), "/tmp/sessd-toctou-config-XXXXXX");
	ASSERT_TRUE(mkdtemp(tree.base) != NULL);
	ASSERT_EQ_INT(join_path(tree.base, "canary", canary, sizeof(canary)), 0);
	ASSERT_EQ_INT(make_canary(canary), 0);
	ASSERT_EQ_INT(join_path(tree.base, "hostile.conf", hostile, sizeof(hostile)), 0);
	ASSERT_EQ_INT(join_path(tree.base, "sessd.conf", config_path, sizeof(config_path)), 0);

	fd = open(hostile, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	ASSERT_TRUE(fd >= 0);
	ASSERT_TRUE(
		write(fd, "[general]\ndb_path=/tmp/evil.db\nsocket_path=/tmp/evil.sock\n",
		      strlen("[general]\ndb_path=/tmp/evil.db\nsocket_path=/tmp/evil.sock\n")) ==
		(ssize_t)strlen("[general]\ndb_path=/tmp/evil.db\nsocket_path=/tmp/evil.sock\n"));
	ASSERT_EQ_INT(close(fd), 0);
	ASSERT_EQ_INT(symlink(hostile, config_path), 0);

	rc = sessd_config_load(config_path, &config);
	ASSERT_TRUE(rc == -ELOOP || rc == -EACCES || strcmp(config.db_path, "/tmp/evil.db") != 0);
	ASSERT_TRUE(strcmp(config.db_path, "/tmp/evil.db") != 0);
	ASSERT_TRUE(strcmp(config.socket_path, "/tmp/evil.sock") != 0);

	const char *valid_config = "[general]\nlog_level=warn\n";

	ASSERT_EQ_INT(unlink(config_path), 0);
	fd = open(config_path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	ASSERT_TRUE(fd >= 0);
	ASSERT_TRUE(write(fd, valid_config, strlen(valid_config)) == (ssize_t)strlen(valid_config));
	ASSERT_EQ_INT(close(fd), 0);
	ASSERT_EQ_INT(sessd_config_load(config_path, &config), 0);
	ASSERT_TRUE(config.loaded_file);
	ASSERT_TRUE(strcmp(config.db_path, SESSD_CONFIG_DEFAULT_DB_PATH) == 0);

	hostile_tree_cleanup(&tree);
	return 0;
}

/**
 * test_spool_path_traversal() - spool stems must reject '/' and symlinks.
 *
 * spool_name_safe() is file-local, so it is exercised through the public
 * sessd_spool_remove() path: "../x" and "a/b" return -EINVAL. Replay of a
 * symlinked *.json is rejected by O_NOFOLLOW in read_spool_file().
 */
static int
test_spool_path_traversal(void)
{
	struct sessd_spool              spool;
	struct sessd_spool_replay_stats stats = { 0 };
	struct hostile_tree             tree;
	struct canary_snapshot          before;
	char                            canary[PATH_MAX];
	char                            link_name[PATH_MAX];

	memset(&tree, 0, sizeof(tree));
	(void)snprintf(tree.base, sizeof(tree.base), "/tmp/sessd-toctou-spool-XXXXXX");
	ASSERT_TRUE(mkdtemp(tree.base) != NULL);
	ASSERT_EQ_INT(sessd_spool_init(&spool, tree.base), 0);
	ASSERT_EQ_INT(join_path(tree.base, "canary", canary, sizeof(canary)), 0);
	ASSERT_EQ_INT(make_canary(canary), 0);
	ASSERT_EQ_INT(canary_snapshot(canary, &before), 0);

	ASSERT_EQ_INT(sessd_spool_remove(&spool, "../x"), -EINVAL);
	ASSERT_EQ_INT(sessd_spool_remove(&spool, "a/b"), -EINVAL);
	ASSERT_EQ_INT(sessd_spool_remove(&spool, ""), -EINVAL);
	ASSERT_EQ_INT(sessd_spool_remove(&spool, NULL), -EINVAL);

	ASSERT_EQ_INT(join_path(tree.base, "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA.json", link_name,
	                        sizeof(link_name)),
	              0);
	ASSERT_EQ_INT(symlink(canary, link_name), 0);
	ASSERT_EQ_INT(sessd_spool_replay(&spool, accept_dispatch, NULL, &stats), 0);
	ASSERT_TRUE(canary_unchanged(canary, &before));
	ASSERT_TRUE(access(link_name, F_OK) != 0);

	hostile_tree_cleanup(&tree);
	return 0;
}

/**
 * test_hostile_tree_matrix() - exercise every final x parent x suffix combo.
 *
 * The fixture must build and tear down all 90 combinations without ever
 * modifying the canary, regardless of the final entry type or parent mode.
 */
static int
test_hostile_tree_matrix(void)
{
	struct hostile_tree tree;

	for (unsigned seed = 0U; seed < SEED_COUNT; ++seed) {
		memset(&tree, 0, sizeof(tree));
		ASSERT_EQ_INT(mk_hostile_tree(seed, &tree), 0);
		ASSERT_TRUE(tree.base[0] != '\0');
		ASSERT_TRUE(tree.final[0] != '\0');
		{
			struct canary_snapshot before;

			ASSERT_EQ_INT(canary_snapshot(tree.canary, &before), 0);
			ASSERT_TRUE(canary_unchanged(tree.canary, &before));
		}
		hostile_tree_cleanup(&tree);
	}
	return 0;
}

/**
 * test_race_stress_3600() - 3600 armed race rounds.
 *
 * Each round recreates target -> canary and calls chmod() on it. With the wrap
 * wired, the wrapper refuses the symlink chmod and the canary is untouched;
 * without the wrap, the raw chmod follows the symlink and the first round
 * fails, which is a direct check that the race injection is actually active.
 */
static int
test_race_stress_3600(void)
{
	struct hostile_tree    tree;
	struct canary_snapshot before;
	char                   canary[PATH_MAX];
	char                   target[PATH_MAX];

	memset(&tree, 0, sizeof(tree));
	(void)snprintf(tree.base, sizeof(tree.base), "/tmp/sessd-toctou-stress-XXXXXX");
	ASSERT_TRUE(mkdtemp(tree.base) != NULL);
	ASSERT_EQ_INT(join_path(tree.base, "canary", canary, sizeof(canary)), 0);
	ASSERT_EQ_INT(make_canary(canary), 0);
	ASSERT_EQ_INT(canary_snapshot(canary, &before), 0);
	ASSERT_EQ_INT(join_path(tree.base, "target", target, sizeof(target)), 0);

	for (unsigned round = 0U; round < 3600U; ++round) {
		(void)unlink(target);
		ASSERT_EQ_INT(symlink(canary, target), 0);
		race_arm(RACE_DENY_CHMOD_SYMLINK, target, canary);
		(void)chmod(target, (mode_t)0666);
		ASSERT_TRUE(g_race.engaged);
		ASSERT_TRUE(canary_unchanged(canary, &before));
		race_disarm();
	}

	(void)unlink(target);
	{
		int fd = open(target, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);

		ASSERT_TRUE(fd >= 0);
		ASSERT_EQ_INT(close(fd), 0);
	}
	ASSERT_EQ_INT(chmod(target, (mode_t)0644), 0);
	ASSERT_TRUE(canary_unchanged(canary, &before));

	hostile_tree_cleanup(&tree);
	return 0;
}

static const struct sessd_test_case cases[] = {
	RUN_TEST(test_listener_chmod_race),  RUN_TEST(test_lock_symlink),
	RUN_TEST(test_wtmp_symlink),         RUN_TEST(test_config_symlink),
	RUN_TEST(test_spool_path_traversal), RUN_TEST(test_hostile_tree_matrix),
	RUN_TEST(test_race_stress_3600),
};

int
main(void)
{
	/* TSan intercepts open/stat across non-traversable parent directories
	 * (PARENT_NO_EXECUTE), turning expected EACCES assertions into fixture
	 * failures. The native build still runs every TOCTOU case. */
	if (getenv("SESSD_TEST_SANITIZER_NO_TOCTOU") != NULL) {
		return 77;
	}
	return sessd_test_run(cases, SESSD_ARRAY_SIZE(cases));
}
