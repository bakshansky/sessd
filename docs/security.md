<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Security model

Assets, threat model and controls that protect session history are recorded
here. Operational recovery is covered in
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
in session rows, but `pam_sessd.so` writes a bounded, sanitized copy (C0/DEL
bytes replaced with `?`) to a `LOG_INFO` syslog line for correlation. Keep the
syslog target access-controlled.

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

- a root attacker on a production host where only the `sessd` daemon runs, who
  can read the database, attach to the daemon, or replace the binary. **This
  assumption does not hold on the self-hosted CI runners** that execute
  repository-controlled code as root; see
  [Trust of the checkout on self-hosted runners](#trust-of-the-checkout-on-self-hosted-runners).
- remote network attackers: there is no TCP listener, TLS, or remote
  transport;
- container escape and hostile-container scenarios;
- physical access and disk encryption: the database is not encrypted at rest;
  see [limitations.md](limitations.md).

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
  `sshd_t` writing the spool and `sessd_t` connecting to the system bus. It is a
  reference example; see [limitations.md](limitations.md) and
  [contrib/selinux/README.md](../contrib/selinux/README.md).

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

There is no per-user read filtering; any local user can read the full session
list, matching the classic `who`/`last` model. See
[limitations.md](limitations.md). The database itself remains private to the
`sessd` account.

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
3. Follow the corruption recovery procedure in
   [Corruption recovery](operations/integrity.md#corruption-recovery) when the
   database is damaged; exit 3 from `sessd-inspect --json` means corruption.
   There is no automatic repair.
4. Rotate any credentials that appeared in the affected sessions; `sessd`
   itself holds none.
5. Report the issue privately to the maintainer before public disclosure.

## Trust of the checkout on self-hosted runners

The daemon's security model depends on root being trusted on the production
host. That premise is **not true on the self-hosted CI pool**: privileged jobs
in `ci-slow.yml` and `distro.yml` run on `systemd-vm` (and `trusted-only` runs
as UID 0 without a sudoers wrapper), and their payload comes from the checkout
of `main` (`meson.build`, `tests/integration/*.sh`, packaging recipes and the
`run:` blocks of the workflows themselves.

The `vm` environment has **no required reviewers** and the only required
branch-protection check is `CI - fast summary` on GitHub-hosted runners. Every
self-hosted workflow (`ci-slow.yml`, `distro.yml`, `fuzz-nightly.yml`) is manual
`workflow_dispatch` only, with no `push`, `pull_request`, `schedule` or
`workflow_call` trigger; the job-level `github.event_name ==
'workflow_dispatch' && github.ref == 'refs/heads/main'` guard keeps fork PRs
off the VM. This controls *which ref* and *which human* triggers a run, not
*which bytes* root executes: a manual dispatch on `main` reaches root on the
next VM job. A compromised maintainer token or admin bypass therefore defeats
every daemon control above on that VM, including the capability mask,
AppArmor/SELinux profile, Varlink authorization and the privacy of `history.db`.

### External-contributor policy

The repository is being opened to external contributors while `main` is
protected. Today there is one admin/maintainer, so the policy is built to
scale to additional maintainers without blocking current work:

- [`CODEOWNERS`](../.github/CODEOWNERS) starts with a catch-all
  `* @bakshansky` rule (plus explicit rules for build, packaging, runner,
  workflow, source and documentation paths), so no new file can land without
  an owner.
- **Required reviewers:** with one maintainer, **Require review from Code
  Owners** and required approving reviews are not yet enabled (self-review
  would block the sole admin). When a second maintainer joins, enable
  **Require review from Code Owners** on `main` and require at least one
  approving review before merging external PRs.
- **Manual-only self-hosted dispatch:** `ci-slow.yml`, `distro.yml` and
  `fuzz-nightly.yml` are `workflow_dispatch` only, with job-level
  dispatch-on-main guards on every privileged job; no `push`, `schedule`,
  `pull_request` or `workflow_call` can reach the self-hosted pool. Fork PRs
  only run the GitHub-hosted gates in `ci.yml` and `docs.yml`.
- **Blocking policy gate:** `tools/dev/check_ci_policy.py` (in
  `tools/dev/check.sh --quick` and `ci.yml` `gates`) fails the build if the
  CODEOWNERS catch-all or explicit rules, the manual-only triggers, the
  job-level guards, the forbidden privileged argv, or the staging/sudoers
  invariants from `0c67657` regress.
- **Residual debt and plan (E2-E5):** required Code Owners reviews and a second
  maintainer (E2); required reviewers on the `self-hosted`, `trusted-only` and
  `vm` environments, which currently have none (E3); the unprivileged
  `systemd-vm` / root-only artifact-runner split described below (E4); and
  keeping the CI policy gate and `RUNNER-REQUIREMENTS.json` in sync as new
  surfaces are added (E5). Until E3 and E4 land, a write credential on `main`
  still reaches UID 0 on the VM and the trust boundary below remains open.

### The sudoers wrapper boundary (post-staging contract)

The post-staging contract handed off to infra (see
[`RUNNER-REQUIREMENTS.json`](../.github/workflows/RUNNER-REQUIREMENTS.json)
and [sudoers wrapper](development/ci.md#sudoers-wrapper)) narrows the `git` to
root boundary to:

- a single root-owned entrypoint `/usr/local/bin/live-state-systemd.sh` with
  an argv-pinned regex `MODE --staging /opt/sessd/staging/<id>` over 15 modes;
  `env_reset`, `secure_path`, `use_pty`, `root:root 0440` drop-ins, `visudo -cf`;
- a second pinned rule `sudo podman pull` limited to the exact 12 distro
  images; `podman run`, `podman exec`, `sh -c`, `bash -c`, `pull *`,
  `NOPASSWD: ALL` and `SETENV` are forbidden for `git`;
- root-owned staging under `/opt/sessd/staging` (`0700 root:root`, fresh per
  run), where root verifies ownership, `mode & 022 == 0`, absence of symlinks,
  hardlinks and `.git`, and a SHA-256 receipt before launching anything;
- root-owned scripts in `/opt/sessd` and root-owned cleanup of
  `/etc/pam.d/su`, `sessdtest` and the staging directory.

This closes the root podman invocation (`musl-build-test` no longer runs `sudo podman run ... sh -c`
with `-v "$PWD"`) and the mechanical escape channels (TOCTOU, symlink/hardlink,
`.git`/`gitdir:` hooks, writable `:Z` checkout mounts, `$PWD` in root argv).
**It does not close the trust boundary.** Root still executes payload derived from `HEAD` of
`main` (`meson test`, integration scripts, packaging recipes) inside staging,
and `/opt/sessd` is provisioned from the same checkout: ownership of the bytes
is not provenance of the bytes. The contract above is the *target* for infra;
the currently provisioned `systemd-vm` role still uses the pre-staging argv
shape.

Full closure requires an unprivileged `systemd-vm` (checkout, build,
unprivileged tests) plus a separate **root-only runner** that accepts only a
signed/pinned artifact (dist tarball + SHA-256/signature from a root-owned
keyring) and runs only root-owned recipes provisioned from a pinned release
tag. Until then, a root compromise on the CI runner voids the daemon's
assumptions on that host, and CI results from that VM must not be treated as
evidence that the production host is protected against a root attacker.

## Current security boundaries

The complete list of boundaries is in [limitations.md](limitations.md). The
controls above ([Privilege model](#privilege-model),
[Varlink authorization](#varlink-authorization), and
[Database and socket permissions](#database-and-socket-permissions)) operate
within those boundaries.
