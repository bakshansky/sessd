<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# 0009. Live state and PID monitor

## Context

The live view must include sessions recorded by PAM and sessions known only to
systemd-logind, such as display-manager and `systemd-run --scope` sessions. It
must not block on a broken logind or add a second event loop.

Standalone mode must close sessions whose process disappears without a PAM
logout. The kernel process connector reports exits; `/proc` is the fallback.
Containers add a second PID namespace, so a container-local PID is useless to a
host netlink monitor.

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

- Subscribe to `NETLINK_CONNECTOR` process exits and fall back to `/proc`
  polling when netlink is unavailable. Each netlink drain handles at most 256
  datagrams; the rest stay queued for the next `poll(2)` iteration.
- A live PAM login stores the host PID from `SO_PEERCRED` and the process start
  time from `/proc/<pid>/stat` (field 22). When the start time cannot be read,
  the stored start tick is 0.
- Exits are matched by PID and process start ticks. A recorded
  `pid_start_ticks = 0` (unknown start time) is fail-closed: the monitor does
  not close a session by PID alone, so a reused PID cannot close an unrelated
  process. Only a positive start tick participates in matching.
- The current boot ID is read from the kernel
  (`/proc/sys/kernel/random/boot_id`) at startup and cached; boot recovery
  closes sessions whose stored `boot_id` differs.
- `pid <= 0` is never touched by the monitor.
- Automatic closure writes `logout_us = login_us`.
- A replayed login stores `pid=0` because the original peer is gone; it waits
  for a PAM logout or retention.

### Containers

PAM resolves the container ID from cgroup v1/v2 markers (Docker `docker-`,
Podman `libpod-`, CRI-O `crio-`, containerd `cri-containerd-`, LXC
`lxc.payload.`/`lxc/`, nspawn `machine-`, bare 64-hex) and, when cgroup is
private, from the `/docker/containers/...` or `/containers/.../overlay-containers/...`
bind mounts in `mountinfo`.

A containerized daemon must run with `--pid=host` so `SO_PEERCRED` and netlink
use the host PID namespace. The netlink connector is network-namespace scoped,
so host networking and `CAP_NET_ADMIN` are also required for it to see host
exits; without them the daemon logs a warning and uses the 30-second `/proc`
poll. A container marker plus `/proc/1/root` inside the container root triggers
the private-PID warning.

## Implementation anchors

- `src/live_state.c`: `sessd_live_state_init()` selects
  `SESSD_LIVE_STATE_AUTO`/`SYSTEMD`/`STANDALONE`; `collect_logind()` collects
  logind rows; `sessd_live_state_list_active()` merges and deduplicates.
- `src/live_state_systemd.c`: `sd_bus_get_fd()`, `sd_bus_get_events()`,
  `sd_get_sessions()`, and `sd_session_get_username/tty/service/
  remote_host()/leader/start_time()`.
- `src/varlink/varlink_server.c`: `getsockopt(fd, SOL_SOCKET, SO_PEERCRED,
  ...)` immediately after `accept()`.
- `src/varlink/varlink_dispatch.c`: `apply_peer_pid()` maps
  `use_peer_pid=true` to the kernel peer PID and `false` to `pid=0`.
- `src/pid_monitor.c`: `default_netlink_recv()` parses the connector frame;
  `sessd_pid_monitor_netlink_drain()` bounds each drain to 256 datagrams;
  `sessd_pid_monitor_run_due()` closes through
  `sessd_db_session_close_by_pid(..., pid_start_ticks, ...)`.
- `src/pam/proc_identity.c`: `sessd_pam_resolve_container()`,
  `sessd_pam_parse_cgroup()`, and `sessd_pam_parse_mountinfo()`.
- `src/main.c`: `warn_if_private_pid_namespace()` compares `/` and
  `/proc/1/root` inodes.

## Consequences

Standalone and systemd modes share one event loop and one read model. Logind
rows never enter SQLite, so history is not polluted by transient sessions with
no durable identity.

Replayed container sessions remain open by design instead of risking a close of
an unrelated PID. The container marker is reported in `who2`, `last2`, JSON, and
`Status`.
