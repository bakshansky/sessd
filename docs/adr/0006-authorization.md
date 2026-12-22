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
`Login`. The daemon also needs kernel capabilities for the PID monitor and
`/proc` identity checks. The database stays unreadable by ordinary users:
session rows carry user names and tty history.

## Decision

Use world-connectable UNIX socket with per-method authorization.

- `/run/sessd` is `0755 sessd:sessd`; `/run/sessd/io.sessd` is `0666`, so
  unprivileged clients can connect and call only the public methods listed
  below.
- The daemon runs as `sessd`, refuses to start as UID 0, and requires the exact
  effective capability mask `(1 << CAP_NET_ADMIN) | (1 << CAP_SYS_PTRACE)`,
  that is `(1<<12)|(1<<19)`. Extra effective, permitted, bounding, or ambient
  bits are rejected at startup. Write methods are `root_only`: the calling
  peer must be UID 0.
  - `CAP_NET_ADMIN` (bit 12) subscribes to `NETLINK_CONNECTOR`.
  - `CAP_SYS_PTRACE` (bit 19) reads `/proc/<peer_pid>/stat` for sessions owned
    by other users; the start time resists PID reuse.
- The systemd unit uses `User=sessd`, `Group=sessd`, `AmbientCapabilities`, and
  a restricted bounding set. OpenRC, runit, and Slackware use their documented
  capability mechanisms.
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
- A live `LoginConfirmed`/`LoginFailed` may request `use_peer_pid=true`; the
  PID comes from the kernel, never from request data. A client-supplied PID
  would let a root caller attribute an event to any process.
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
