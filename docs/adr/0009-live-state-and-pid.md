<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# 0009. Live state and PID monitor

## Context

The live view must include sessions recorded by PAM and sessions known only to
systemd-logind, such as display-manager and `systemd-run --scope` sessions. It
must not block on a broken logind or add a second event loop.

Standalone mode must close sessions whose process disappears without a PAM
logout. A kernel pidfd bound to the peer at `accept(2)` identifies that exact
process instance, so exit detection needs no privilege and no PID-reuse
heuristics. Linux >= 6.5 is required for `SO_PEERPIDFD`.

## Decision

### Modes

`live_state` is a startup-only setting:

- `auto` tries systemd-logind and falls back to standalone with a warning;
- `enabled` requires logind and fails startup if it is unavailable;
- `disabled` uses the PAM read model and PID monitoring only.

### Merge and dedup

`Who` returns the union:

- PAM rows with UUIDv7 identity and `source = "pam"`;
- logind-only rows with `source = "logind"`, no persisted history row, and empty
  `session_id`/`event_id`.

A logind row is suppressed when `(user, tty, leader pid)` matches a PAM row; a
NULL logind tty matches any PAM tty. The PAM row wins: only PAM rows carry
persisted history and a session id. `Status` exposes `live_state_mode`,
`logind_healthy`, `active_sessions_pam`, `active_sessions_logind`, and
`active_sessions_container`.

The daemon uses `sd_bus_get_fd()`/`sd_bus_get_events()` in the existing
`poll(2)` loop. A later logind outage sets `logind_healthy=false` but does not
stop the daemon.

### PID monitor

- At `accept(2)`, the daemon reads `SO_PEERCRED` and `SO_PEERPIDFD` together.
  The pidfd pins the peer process instance and becomes readable when that
  process exits; the loop polls it alongside the sockets and closes the
  matching session. No netlink connector, `/proc` polling, or
  `CAP_NET_ADMIN`/`CAP_SYS_PTRACE` is used.
- A live PAM login stores the host PID from `SO_PEERCRED` together with its
  peer pidfd. The kernel pidfd identity makes start-tick matching from
  `/proc/<pid>/stat` unnecessary.
- The current boot ID is read from the kernel
  (`/proc/sys/kernel/random/boot_id`) at startup and cached; boot recovery
  closes sessions whose stored `boot_id` differs.
- `pid <= 0` is never touched by the monitor.
- Automatic closure writes `logout_us = login_us`.
- A replayed login stores `pid=0` because the original peer and its pidfd are
  gone; it waits for a PAM logout or retention.

### Containers

PAM resolves the container ID from cgroup v1/v2 markers (Docker `docker-`,
Podman `libpod-`, CRI-O `crio-`, containerd `cri-containerd-`, LXC
`lxc.payload.`/`lxc/`, nspawn `machine-`, bare 64-hex) and, when cgroup is
private, from the `/docker/containers/...` or `/containers/.../overlay-containers/...`
bind mounts in `mountinfo`.

Because `SO_PEERPIDFD` refers to a process in the daemon's PID namespace, a
containerized daemon must run with `--pid=host` to receive host pidfds for host
PAM services. The daemon also reads `/proc/1/environ` and `/proc/1/root` for
container detection and warns when it is inside a private PID namespace.

## Implementation anchors

- `src/live_state.c`: `sessd_live_state_init()` selects
  `SESSD_LIVE_STATE_AUTO`/`SYSTEMD`/`STANDALONE`; `collect_logind()` collects
  logind rows; `sessd_live_state_list_active()` merges and deduplicates.
- `src/live_state_systemd.c`: `sd_bus_get_fd()`, `sd_bus_get_events()`,
  `sd_get_sessions()`, and `sd_session_get_username/tty/service/
  remote_host()/leader/start_time()`.
- `src/varlink/varlink_server.c`: `getsockopt(fd, SOL_SOCKET, SO_PEERCRED, ...)`
  and `getsockopt(fd, SOL_SOCKET, SO_PEERPIDFD, ...)` immediately after
  `accept()`; the pidfd is registered with the poll loop.
- `src/pid_monitor.c`: polls peer pidfds and closes matching sessions when a
  pidfd becomes readable.
- `src/pam/proc_identity.c`: `sessd_pam_resolve_container()`,
  `sessd_pam_parse_cgroup()`, and `sessd_pam_parse_mountinfo()`.
- `src/main.c`: `warn_if_private_pid_namespace()` compares `/` and
  `/proc/1/root` inodes and checks `/proc/1/environ`.

## Consequences

Standalone and systemd modes share one event loop and one read model. Logind
rows never enter SQLite, so history is not polluted by transient sessions with
no durable identity.

Exit detection is tied to the kernel pidfd instance rather than a PID and start
tick, so a reused PID cannot close an unrelated session. Replayed container
sessions remain open by design instead of risking a close of an unrelated PID.
The container marker is reported in `who2`, `last2`, JSON, and `Status`.
