/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#ifndef SESSD_COMMON_H
#define SESSD_COMMON_H

#include <errno.h>
#include <stddef.h>
#include <stdint.h>

/* Field capacities include the trailing NUL. They match the fixed database
 * columns and the Varlink/dispatch buffers:
 * - USER: Linux LOGIN_NAME_MAX is 256.
 * - TTY: Linux TTY_NAME_MAX is 64.
 * - HOST: DNS allows 253 characters; round to 256 with NUL.
 * - SERVICE: PAM service names are short practical identifiers.
 * - SOURCE_IP: INET6_ADDRSTRLEN is 46; 64 leaves room for a scope suffix.
 * - BOOT_ID: canonical UUID text is 36 characters plus NUL.
 * - CONTAINER: Docker/Podman IDs are 64 hex characters; 128 covers
 *   Kubernetes-style names without truncating runtime IDs.
 * - SOURCE: internal tags such as "pam" and "logind".
 * - PATH: Linux PATH_MAX is 4096, including NUL.
 * - UUID_STR: 36 characters plus NUL.
 */
#define SESSD_MAX_USER_LEN 256U
#define SESSD_MAX_TTY_LEN 64U
#define SESSD_MAX_HOST_LEN 256U
#define SESSD_MAX_SERVICE_LEN 64U
#define SESSD_MAX_SOURCE_IP_LEN 64U
#define SESSD_MAX_BOOT_ID_LEN 37U
#define SESSD_MAX_CONTAINER_LEN 128U
#define SESSD_MAX_SOURCE_LEN 32U
#define SESSD_MAX_PATH_LEN 4096U
#define SESSD_UUID_STR_LEN 37U

/* Storage uses microseconds because two logins in the same second must still sort stable in the history view; a day is the retention/spool aging unit. A coarser tick would collapse that ordering. */
#define SESSD_USEC_PER_SECOND INT64_C(1000000)
#define SESSD_USEC_PER_DAY (INT64_C(24) * INT64_C(3600) * SESSD_USEC_PER_SECOND)

/* Fixed UUIDv5 namespace so migration event ids stay deterministic across runs. If it were random, re-importing the same wtmp file would produce fresh ids and duplicate the history. */
#define SESSD_NAMESPACE_SESSD "7d3e9a42-6b1c-5f80-9a2d-4c8e1b7f3a60"

#define SESSD_ARRAY_SIZE(array) (sizeof(array) / sizeof((array)[0]))

/* Small result vocabulary returned by public helpers. The negative values are
 * errno constants so callers can use strerror(-rc) and standard error paths. */
#define SESSD_OK 0
#define SESSD_ERR_INVALID_ARGUMENT (-EINVAL)
#define SESSD_ERR_NO_MEMORY (-ENOMEM)
#define SESSD_ERR_IO (-EIO)
#define SESSD_ERR_NOT_SUPPORTED (-ENOTSUP)

typedef int sessd_rc_t;

/**
 * enum sessd_exit_code - process exit status for daemon and tools.
 *
 * OK is success, FAILURE is a runtime error, USAGE is a CLI or configuration
 * error (the daemon exits 2 before opening the database).
 */
enum sessd_exit_code {
	SESSD_EXIT_OK = 0,
	SESSD_EXIT_FAILURE = 1,
	SESSD_EXIT_USAGE = 2,
};

/* The daemon creates history.db, WAL, SHM, and the socket; 0077 keeps the
 * database private, while the socket and its directory are chmodded
 * explicitly to their public read-only modes. */
#define SESSD_DAEMON_UMASK 0077U
#define SESSD_DEV_NULL "/dev/null"

/* Two descriptors, not one: a read end and a write end, because the self-pipe need both to wake the poll loop from a signal handler. */
#define SESSD_SIGNAL_PIPE_FDS 2U

/* One-byte self-pipe payloads distinguish shutdown from reload. The values are
 * deliberately small and stable for signal-handler writes. */
#define SESSD_SIGNAL_BYTE_TERMINATE 0x01U
#define SESSD_SIGNAL_BYTE_RELOAD 0x02U

#endif /* SESSD_COMMON_H */
