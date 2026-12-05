<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Security model

This document describes the assets, threat model, and controls that protect
session history. Operational recovery is covered in
[operations/troubleshooting.md](operations/troubleshooting.md) and
[operations/integrity.md](operations/integrity.md).

## Assets

| Asset | Location | Protection |
| :--- | :--- | :--- |
| Session history | `/var/lib/sessd/history.db`, `-wal`, `-shm` | Owned by `sessd`; mode `0600`; daemon umask `0077`. |
| PAM fallback spool | `/var/lib/sessd/spool/*.json` | Directory `2770 root:sessd`; files `0640`, setgid inheritance. |
| Varlink socket | `/run/sessd/io.sessd` | Socket `0666`, directory `0755`; per-method authorization. |
| Configuration | `/etc/sessd/sessd.conf` | Paths and log level; no secrets. |
| Legacy wtmp/btmp | `/var/log/wtmp`, `/var/log/btmp` | Optional compatibility copy; only when the shadow writer is enabled. |

`sessd` does not store passwords, password hashes, PAM conversation data, or
environment variables. `PAM_RUSER` is remote-originated data. It is not persisted
in session rows, but `pam_sessd.so` writes it verbatim to a `LOG_INFO` syslog
line for correlation. A caller who controls the remote user field can place
arbitrary text in that line. Keep the syslog target access-controlled.

## Threat model

In scope:

- a local unprivileged user who can connect to the Varlink socket;
- a malicious or buggy local client that sends malformed, oversized, or
  repeated requests;
- a compromised PAM-invoking service such as `sshd`, which can write spool
  files as root;
- accidental corruption, disk-full, read-only filesystems, and crashed
  daemons;
- PID reuse between a recorded session and an unrelated process.

Out of scope:

- a root attacker, who can read the database, attach to the daemon, or replace
  the binary;
- remote network attackers: there is no TCP listener, TLS, or remote
  transport;
- container escape and hostile-container scenarios;
- physical access and disk encryption: the database is not encrypted at rest.

## Privilege model

The daemon runs as dedicated `sessd` account and refuses to start as UID 0.
Before opening the database or socket it verifies that the effective capability
set is exactly `(1 << CAP_NET_ADMIN) | (1 << CAP_SYS_PTRACE)` -- bits 12 and 19,
i.e. `(1<<12)|(1<<19)`. Extra effective, permitted, bounding, or ambient bits
are rejected; a stray ambient bit would be inherited by PAM helpers.

| Capability | Why it is needed |
| :--- | :--- |
| `CAP_NET_ADMIN` (bit 12) | Subscribe to `NETLINK_CONNECTOR` process events for the PID monitor. |
| `CAP_SYS_PTRACE` (bit 19) | Read `/proc/<peer_pid>/stat` for sessions owned by other users; the start time resists PID reuse. |

The systemd unit grants them with `AmbientCapabilities` and restricts the
bounding set to the same two capabilities. OpenRC uses
`supervise-daemon --capabilities`; the Void runit service and the Slackware
`rc.sessd` script use `setpriv --inh-caps`/`--ambient-caps`. The daemon binary
is not setuid. `pam_sessd.so` runs with the privileges of the PAM service
because it executes inside that service, not as a separate privileged daemon.

## systemd sandbox

The shipped [sessd.service](../contrib/systemd/sessd.service) applies defense in
depth beyond the non-root account and the capability check:

- `ProtectSystem=strict` makes the filesystem read-only except for explicitly
  writable paths. `StateDirectory=sessd` and `RuntimeDirectory=sessd` provide
  the state and socket directories; `ReadWritePaths=-/var/log` keeps the log
  directory writable across wtmp/btmp rotation.
- `ProtectHome=read-only`, `ProtectClock=yes`, `ProtectKernelLogs=yes`,
  `ProtectKernelModules=yes`, and `ProtectKernelTunables=yes` block unrelated
  host state.
- `PrivateDevices=yes` with `DevicePolicy=closed` removes physical device
  nodes; the daemon only needs its existing descriptors.
- `MemoryDenyWriteExecute=yes` enforces W^X. The daemon does not enable
  SQLite's JIT or create executable mappings.
- `SystemCallFilter=@system-service` limits the process to the service-call
  set. `RestrictAddressFamilies=AF_UNIX AF_NETLINK` prevents INET sockets.
- `NoNewPrivileges=yes`, `RestrictRealtime=yes`, `RestrictSUIDSGID=yes`, and
  `LockPersonality=yes` block common escalation paths.
- `UMask=0077` keeps new database, WAL, and SHM files private even if the
  daemon is started outside systemd.
- `LimitCORE=0` prevents a crash from writing memory to disk. `LimitNOFILE`,
  `MemoryMax`, and `MemoryHigh` bound resource use; `OOMScoreAdjust=-500`
  makes the sessd daemon less likely to be killed before ordinary user
  processes.

The unit deliberately does **not** set `RuntimeMaxSec`: a runtime limit would
terminate a healthy long-running daemon. Liveness is handled by
`Restart=on-failure` and by the readiness of the Varlink socket.

The same properties are exercised in the systemd VM test: the service starts
with the full sandbox and creates its socket. The live-state and package jobs
exercise login/logout under that sandbox.

## AppArmor and SELinux

The source tree ships two mandatory-access-control profiles. The SELinux policy
is a reference example only. The AppArmor profile is installed and enforced on
Debian:

- [AppArmor profile](../contrib/apparmor/usr.sbin.sessd): a usrmerge-aware
  `/usr/{sbin,bin}/sessd` profile allowing only the two capabilities, UNIX and
  netlink sockets, the state, spool, runtime and config paths, `/proc`
  status/stat reads, and the optional wtmp/btmp files. It explicitly denies
  `/etc/shadow`, `/etc/gshadow`, `/etc/passwd`, `/etc/group`, kernel-module
  controls, and `/sys`. Debian installs and CI-enforces this profile.
- [SELinux policy](../contrib/selinux/sessd.te): defines `sessd_t`,
  `sessd_exec_t`, `sessd_var_lib_t`, `sessd_spool_t`, `sessd_var_run_t`,
  `sessd_tmp_t`, and `sessd_etc_t`; the file contexts label the binary, config,
  state, spool, and runtime paths. The module allows the daemon's socket,
  netlink, state, and `/proc` access, and adds narrowly scoped rules for
  `sshd_t` writing the spool and `sessd_t` connecting to the system bus. It is
  an example only: no package installs or loads it, and the build does not
  compile `sessd.te`. On an SELinux system the daemon runs in the default domain
  unless the operator builds and loads the module manually.

CI verifies the AppArmor profile on Debian. SELinux runtime verification is
limited to Fedora environments and is listed in [limitations.md](limitations.md).

## Auditd and logging

When built with `libaudit` (`-Daudit=auto|enabled`), successful logins, failed
authentications, and account changes are recorded with
`audit_log_user_message()` as `AUDIT_USER_LOGIN`, `AUDIT_USER_ERR`, and
`AUDIT_USER_ACCT`. The audit record contains the event text, user, and PID; it
never contains a password or PAM response. If libaudit is unavailable, the call
is a no-op and the syslog path remains.

`Login`, `LoginConfirmed`, `LoginFailed`, `Logout`, and `Prune` also emit a
structured JSON record through syslog with `timestamp`, `level`, `event`,
`user`, `pid`, `result`, and the journald aliases `MESSAGE`, `PRIORITY`,
`SESSD_EVENT`, and `SESSD_USER`. Security events
(permission denied, oversized message, connection exhaustion, degraded writes,
PAM spooling) use the `LOG_AUTH` facility.

## Varlink authorization

- `/run/sessd` is `0755 sessd:sessd`; `/run/sessd/io.sessd` is `0666`.
- The server captures `struct ucred` with `SO_PEERCRED` immediately after
  `accept(2)` and never re-reads it per message.
- Root-only methods: `Login`, `LoginConfirmed`, `LoginFailed`, `Confirm`,
  `Logout`, `Prune`, and `Lastb`.
- Public methods: `Who`, `Last`, `Lastlog`, `Status`, `GetInfo`, and
  `GetInterfaceDescription`.
- A live `LoginConfirmed`/`LoginFailed` may request `use_peer_pid=true`. The
  PID comes from the kernel credentials, never from request data. The daemon
  records the process start time to detect PID reuse. A replayed request uses
  `use_peer_pid=false` and stores `pid=0`.
- A non-root caller of a write method receives
  `io.sessd.Error.PermissionDenied`; the attempt is logged to `LOG_AUTH` with
  the peer UID and method.

Transport bounds are part of the DoS posture:

| Bound | Value |
| :--- | :--- |
| Concurrent connections | 64 |
| Input frame | 64 KiB |
| Idle timeout | 30 s |
| Response | 512 KiB |
| Response rows | 5000 |

There is no per-user read filtering. Any local user can read the full session
list, matching the classic `who`/`last` model. The database itself remain
private to the `sessd` account.

## PAM spool

- Directory `/var/lib/sessd/spool`, mode `2770 root:sessd`.
- One JSON file per event, mode `0640`, named by a validated UUIDv7
  `event_id`.
- Creation uses a temporary file, `fsync`, and an atomic `link(2)`; an existing
  event is a no-op.
- Replay removes a file only after success or a permanent error. Transport
  errors, `DatabaseUnavailable`, and protocol-version skew keep it.
- TTL is 24 hours after a replay attempt, or 7 days while the daemon is down.
  Corrupt files are logged and removed.
- The PAM module never denies a login. It returns `PAM_SUCCESS` even when the
  daemon is unavailable; an `ENOSPC` spool failure is logged and the event may
  be lost.

## Database and socket permissions

The daemon sets `umask(0077)` before opening the database and then explicitly
`chmod`s `history.db`, `history.db-wal`, and `history.db-shm` to `0600`.
`restrict_database_permissions()` also fixes a permissive mode left by an older
install. The directory `/var/lib/sessd` is `0700 sessd:sessd`.

`sessd-inspect` is an administrator tool and reads the file directly. It does
not open the socket. `--vacuum` is read-write, checkpoints and truncates the
WAL, and returns `-EBUSY` if a running daemon holds the required locks; stop
the service before vacuuming.

## Incident response

If compromise is suspected:

1. Stop `sessd`. PAM keeps spooling, so logins continue to succeed.
2. Preserve `history.db`, `-wal`, `-shm`, the spool, and the system audit log.
3. Run `sessd-inspect --json` on a copy; exit 2 means corruption.
4. Move the database aside, restart, and let spool replay restore pending
   events. There is no automatic repair.
5. Rotate any credentials that appeared in the affected sessions; `sessd`
   itself holds none.
6. Report the issue privately to the maintainer before public disclosure.

## Current security boundaries

- The database is not encrypted at rest.
- Read methods expose the full session list to any local user.
- There is no remote transport or TLS.
- Logind-only and container-only live sessions are not persisted as history
  rows; PAM sessions inside a container are.
- Automatic database repair is not implemented.
