<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# 0006. Authorization and capabilities

## Context

The daemon exposes `/run/sessd/io.sessd`. The PAM module runs as root inside
services such as `sshd` and must write events. Unprivileged users must be able
to run `who2`, `last2`, and `lastlog2`, matching classic `who`/`last`.
`lastb2` is root-only like classic `lastb`.

Socket file permissions control who can `connect()`, not which methods a
connected client may call. A `0666` socket alone would let any user invoke
`Login`. The database stays unreadable by ordinary users: session rows carry
user names and tty history.

## Decision

Use world-connectable UNIX socket with per-method authorization, UID 0 for
writes, and no Linux capabilities.

- `/run/sessd` is `0755 sessd:sessd`; `/run/sessd/io.sessd` is `0666`, so
  unprivileged clients can connect and call only the public methods listed
  below.
- The daemon runs as `sessd`, refuses to start as UID 0, and requires zero
  Linux capabilities: `CapInh`, `CapPrm`, `CapEff`, `CapBnd`, and `CapAmb` are
  all 0, and `NoNewPrivs` is 1. The startup check reads `/proc/self/status` and
  fails closed if any capability bit or `NoNewPrivs` differs. No ambient,
  bounding, or inherited capability is granted to helpers or PAM processes.
- The service manager runs the daemon as the unprivileged `sessd` account with
  no capability grants and `NoNewPrivileges=yes`, which also covers OpenRC,
  runit, and Slackware init scripts.
- `SO_PEERCRED` is captured once at `accept(2)` and never re-read per message.
  Credentials belong to the socket, not to a request. A failed or truncated
  `getsockopt` leaves the peer UID at `(uid_t)-1`, so the root-only gate fails
  closed.
- Root-only methods: `Login`, `LoginConfirmed`, `LoginFailed`, `Confirm`,
  `Logout`, `Prune`, `Lastb`.
- Public methods: `Who`, `Last`, `Lastlog`, `Status`, `GetInfo`,
  `GetInterfaceDescription`.
- A denied call returns `io.sessd.Error.PermissionDenied`; the attempt is
  logged to `LOG_AUTH` with the peer UID and method.
- The kernel peer pidfd is obtained with `SO_PEERPIDFD` at `accept(2)` alongside
  `SO_PEERCRED`. The daemon polls that pidfd and closes the live session when it
  becomes readable on process exit. This provides exit detection and PID-reuse
  safety without `CAP_SYS_PTRACE`, `/proc/<other>/stat` start ticks, or a
  netlink subscription; Linux >= 6.5 is required.
- The database and its WAL/SHM are `0600 sessd:sessd`; the daemon sets
  `umask(0077)` and explicitly chmods them. SQLite creates WAL/SHM later with
  the process umask, which would expose them otherwise. `sessd-inspect` is an
  administrator tool.
- There is no per-user read filtering: read methods expose the full session
  list, matching classic `who`/`last`. Adding it would break those tools and
  give a false sense of privacy for data already visible to every local user.

## Consequences

Any local user can open a connection, so the server bounds connection count,
message size, response size, and idle time. Without those bounds one
unprivileged client could exhaust the daemon with cheap requests. Write
methods remain root-only, and the socket mode does not grant write access to
ordinary users.

The database is private to `sessd`. A compromised unprivileged client can only
call public read methods; a compromised root process already has the data, so
hiding the database from root would only add complexity.
