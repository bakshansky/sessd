<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Architecture

`sessd` stores login history in SQLite and exposes a session-oriented read
model over a local Varlink socket. It replaces the fixed-layout
`utmp`/`wtmp`/`btmp`/`lastlog` paths with transactional writes and 64-bit
timestamps. SQLite is the sole authoritative runtime store; sessd does not
write wtmp, btmp, or lastlog. Classic tools and PAM continue to maintain those
files, which sessd reads only offline.

The binding protocol is [protocol.varlink](protocol.varlink). Security controls
are described in [security.md](security.md); operational behavior is in
[operations/service.md](operations/service.md).

## Components

| Component | Runs as | Responsibility |
| :--- | :--- | :--- |
| `sessd` | `sessd` (never UID 0, zero capabilities) | Owns the SQLite journal, Varlink socket, live-state view, and pidfd PID monitor. |
| `pam_sessd.so` | root inside the PAM service | Writes a durable spool event, then calls `LoginConfirmed`, `LoginFailed`, or `Logout`. Never denies a login. |
| `last2`, `who2`, `lastlog2` | calling user | Thin Varlink clients. `last2 -f` is the offline exception that reads a legacy wtmp file. |
| `lastb2` | calling user (root for `Lastb`) | Thin Varlink client for failed logins. `Lastb` is a root-only method; `lastb2 -f` reads a legacy btmp file offline. |
| `sessd-migrate` | administrator | Offline import from binary wtmp/btmp/lastlog and SQLite wtmpdb/lastlog2. |
| `sessd-inspect` | administrator | Direct database diagnostics; `--vacuum` is an offline write and needs an exclusive database. |

The daemon runs as the unprivileged `sessd` account with zero Linux
capabilities, refuses to start as UID 0, and requires Linux >= 6.5 for
`SO_PEERPIDFD`. The privilege gate, spool and database permissions, and the
security boundaries are specified in [security.md](security.md) and
[limitations.md](limitations.md).

## Write path

1. A service calls `pam_sessd.so` in its PAM stack.
2. The module writes one JSON event to `/var/lib/sessd/spool`, then contacts
   the daemon. The spool directory and file modes, setgid inheritance, and
   atomic `link(2)` publication are specified in [security.md](security.md).
3. The module calls `io.sessd.LoginConfirmed` at the PAM confirmation point,
   `io.sessd.LoginFailed` for an authfail observation, or `io.sessd.Logout` for
   a session close. The two-phase `Login`/`Confirm` pair exists for direct
   Varlink clients; PAM does not use it.
4. The daemon authorizes the call from `SO_PEERCRED` captured at `accept(2)`.
   It also takes `SO_PEERPIDFD` at `accept(2)` so the kernel peer pidfd can
   close the session on process exit; request data cannot override the kernel
   identity.
5. The daemon writes the event in a SQLite transaction. A successful login is
   a CONFIRMED `login` row; an authfail is a CLOSED `failed` row; a logout
   closes the matching CONFIRMED session. SQLite triggers update the `lastlog`
   row when a login is confirmed.
6. Success or a permanent error removes the spool entry. Transport errors,
   `DatabaseUnavailable`, and protocol-version skew keep it for replay.

The session state machine uses a client-generated UUIDv7 `event_id` as the
idempotency key and a daemon-generated UUIDv7 `session_id` as the public
identity. A PENDING row becomes CONFIRMED or ABORTED. Boot recovery closes
sessions whose stored `boot_id` differs from the current boot, and the PID
monitor closes sessions whose process has exited.

## Read path

`Who`, `Last`, `Lastlog`, `Status`, `GetInfo`, and
`GetInterfaceDescription` are public. `Login`, `LoginConfirmed`, `LoginFailed`,
`Confirm`, `Logout`, `Prune`, and `Lastb` require root. The table is enforced in
`src/varlink/varlink_dispatch.c`; see [security.md](security.md) for details.

`Who` merges two sources:

- PAM rows from SQLite, with their UUIDv7 identity and `source = "pam"`;
- logind-only sessions learned through `sd-login`/`sd-bus`, with
  `source = "logind"` and no persisted history row.

A logind session whose `(user, tty, leader pid)` matches a PAM row is treated as
a duplicate; the PAM row wins. A logind-only id such as `c1` is not a sessd
UUIDv7 id, and its row has empty `session_id` and `event_id` fields; it is never
inserted into the history database. PAM rows expose their container ID in
`who2`, `last2`, and JSON; logind-only rows have an empty container. `Status`
reports both counts plus the number of active PAM sessions with a container ID.

`Last` and `Lastlog` return the session-oriented read model, not raw event
rows: one session with a login time, optional logout time, and
`still_logged_in`. `Lastb` returns failed-login entries and requires root.

## Storage

`history.db` uses SQLite WAL mode with `synchronous=NORMAL`,
`foreign_keys=ON`, and `trusted_schema=OFF`. Auto-vacuum is off; space is
reclaimed by the offline `sessd-inspect --vacuum`, which checkpoints and
truncates the WAL and then runs `VACUUM`. It contains:

- `events`: the append-oriented journal of login, logout, reboot, and
  failed-login rows;
- `lastlog`: one row per user, updated by triggers on confirmation.

The schema has an explicit `user_version`. A new database is initialized at
version 1; a newer version is rejected with `-ENOTSUP`. The offline tools share
the schema helpers but link the database and core archives, not the daemon.

SQLite is the source of truth. The daemon is the only writer and takes an
exclusive `flock(2)` on a `<db_path>.lock` sidecar at startup; a second daemon
fails with `-EBUSY` instead of racing the first. Startup runs
`PRAGMA quick_check(1)` with a 50 ms budget. If no `.clean_shutdown` marker was
found, it then runs a full `PRAGMA quick_check` with a 5 s budget. A failed
write sets a sticky degraded reason:

| Reason | Typical cause |
| :--- | :--- |
| `corruption` | `quick_check` or an integrity check reported damage |
| `disk_full` | `SQLITE_FULL` / `ENOSPC` |
| `readonly` | `SQLITE_READONLY` |
| `busy` | `SQLITE_BUSY`/`SQLITE_LOCKED` after the busy timeout |
| `io_error` | any other SQLite I/O failure |

While degraded, writes return `DatabaseUnavailable`, PAM keeps events in the
spool, and reads plus `Status` continue to work. `sessd-inspect` diagnoses the
file, then an administrator frees space or moves the database aside and
restarts the daemon. Security boundaries, including the absence of automatic
repair, are specified in [limitations.md](limitations.md) and
[security.md](security.md).

SQLite is the sole authoritative runtime store. sessd does not write wtmp,
btmp, or lastlog; classic system tools and PAM continue to maintain those files
on their own. Existing historical files are read offline by `sessd-migrate`
and by `last2 -f` / `lastb2 -f`, using the independent 384-byte wtmp/btmp and
292-byte lastlog decoders in `src/util_wtmp.c`. Those decoders use
`_Static_assert` to check field offsets; the unsigned 32-bit `tv_sec` field is
decoded as `uint32_t` seconds so post-2038 values are not mistaken for pre-1970
dates.

## PID monitor

The PID monitor polls peer pidfds obtained with `SO_PEERPIDFD` at `accept(2)`.
A pidfd pins the exact peer process instance and becomes readable when that
process exits, so no capability, `/proc` polling, or start-tick matching is
needed. A replayed login has no live peer and stores `pid = 0`; the exact
behavior is described in
[Replayed container logins lose the host PID](limitations.md#replayed-container-logins-lose-the-host-pid).
Linux >= 6.5 is required.

## Live state

`live_state` is a startup-only setting. The accepted values and their behavior
are defined in the `live_state` key of [sessd.conf(5)](man/sessd.conf.5) and in
[configuration.md](usage/configuration.md).

`SYSTEMD` and `STANDALONE` are internal enum names, not accepted config values;
see [sessd.conf(5)](man/sessd.conf.5). In logind mode, logind is the
live-session authority. A later logind outage is reported through `Status`
(`logind_healthy=false`) but does not stop the daemon. In standalone mode, live
sessions come from the PAM read model and the PID monitor. Container sessions
are tracked in both modes because the daemon records the host PID from
`SO_PEERCRED`; a containerized daemon must run with `--pid=host` to see host PIDs.

## Event loop and configuration reload

The daemon is single-threaded and runs one `poll(2)` loop over:

- the signal self-pipe;
- the Varlink listener and clients;
- the logind D-Bus descriptor;
- the peer pidfds obtained with `SO_PEERPIDFD` at `accept(2)`.

Signals set flags or write to the self-pipe; `SIGPIPE` is ignored. `SIGHUP`
calls `reload_config()` and is wired to `ExecReload` in the systemd unit. An
OR flag carries the reload even when the pipe is full.

A reload re-reads the file passed to `--config` (the systemd unit uses
`/etc/sessd/sessd.conf`) and applies:

- `log_level`;
- `prune_after_days`.

`db_path`, `socket_path`, and `live_state` are restart-only; a changed value is
ignored with a warning. An invalid configuration file keeps the current
configuration and logs the parse error. Unknown keys are counted and ignored.

## Shutdown and recovery

At clean shutdown the daemon writes a `.clean_shutdown` marker next to the
database. Startup consumes the marker before any other work, then:

1. opens and validates the database schema and configures the startup health
   check and pending-session recovery;
2. initializes live state;
3. replays the PAM spool;
4. starts the PID monitor;
5. creates the Varlink socket and runs the event loop.

A crash leaves the marker absent. The next startup performs the larger check
and closes sessions from the previous boot; that boot-id check runs in periodic
maintenance, not as a separate startup step. The PAM spool stays the durable
fallback for events the daemon could not process before it stopped.
