<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# VM, AppArmor, and SELinux

Rootful containers can run systemd as PID 1 and logind, but they cannot provide
a full boot. The project keeps a private systemd VM for checks that need one:
`machinectl`, idle hints, package installs, and MAC enforcement. The VM runs on
a self-hosted Forgejo runner. It is private to the CI infrastructure, NAT-only,
and not exposed to the public network. VM jobs carry a per-job guard: fork
pull requests skip them, so repository-controlled shell never runs under the
runner's passwordless-sudo wrappers.

## Systemd VM checks

The VM runs Debian 13 with systemd and logind. It covers:

- `live-state-systemd` -- logind restart and kill/restore, `NameOwnerChanged`
  in both directions, PAM/logind deduplication, `machinectl`, and idle hints
  where the environment supports them;
- `coverage-vm-live-state` -- the per-file coverage gate for
  `src/live_state_systemd.c`;
- `containerized-sessd` -- a host-PID container login closed through netlink,
  and the private-PID-namespace warning without `--pid=host`;
- the package matrix -- Debian/Ubuntu, Fedora, Rocky, openSUSE, Arch, Alpine,
  Void, Gentoo, and Slackware install/start/remove tests;
- the sandbox check -- AppArmor or SELinux enforcement for the running daemon.

The tests restore the PAM files and transient units they touch in their cleanup
paths. The checks are rootful and gated:

| Gate | What it selects | Behavior without the gate |
| :--- | :--- | :--- |
| `SESSD_SYSTEMD_TEST=1` | Meson `systemd-privileges` test | exits 77 (Meson SKIP) |
| `SESSD_SANDBOX_TEST=1` | `systemd_sandbox_vm.sh` | prints SKIP, exits 0 |
| `SESSD_MAC_TEST=1` | `mac_test_vm.sh` | prints SKIP, exits 0 |

The exact workflow is `.forgejo/workflows/ci.yml`; runner roles are in
[../development/ci.md](../development/ci.md).

## AppArmor

The profile is `contrib/apparmor/usr.sbin.sessd`:

- allows only `cap_net_admin` and `cap_sys_ptrace`;
- allows UNIX and netlink sockets;
- allows `/run/sessd`, `/var/lib/sessd`, `/etc/sessd/sessd.conf`,
  `/etc/machine-id`, `/var/log/wtmp`, `/var/log/btmp`, the D-Bus and systemd
  journal sockets, and the required `/proc` stat, status, cgroup, and boot ID
  reads;
- explicitly denies `/etc/shadow`, `/etc/gshadow`, `/etc/passwd`,
  `/etc/group`, `/proc/sys/kernel/modules_disabled`, and `/sys`.

The Debian VM installs the profile in enforcing mode, restarts `sessd`, opens a
real PAM session, and fails on any new `apparmor="DENIED"` record for the
daemon. This is the AppArmor CI gate.

## SELinux

The policy module is in `contrib/selinux/`:

- `sessd.te` define `sessd_t`, `sessd_exec_t`, `sessd_var_lib_t`,
  `sessd_spool_t`, `sessd_var_run_t`, `sessd_tmp_t`, and `sessd_etc_t`;
- `sessd.fc` labels the binary, configuration, state, spool, and runtime paths;
- `sessd.if` exposes `sessd_domtrans`, `sessd_read_state`, and
  `sessd_read_spool`;
- optional rules cover `sshd_t`, `login_t`, and `crond_t` writing the spool,
  `sessd_t` connecting to the system bus, and ptrace of unconfined and user
  domains.

The policy is an example: no package installs or enforces it, and the build
does not compile `sessd.te`; it must be built and loaded manually. SELinux
runtime verification is limited to Fedora environments where SELinux is
enabled in Enforcing mode. The Debian CI path verifies AppArmor, not SELinux.
See [../limitations.md](../limitations.md).

## Sandbox properties exercised

The VM starts `sessd.service` with the unit sandbox:

- `ProtectSystem=strict`, `ProtectHome=read-only`, `StateDirectory=sessd`, and
  `RuntimeDirectory=sessd`;
- `PrivateDevices=yes`, `DevicePolicy=closed`;
- `MemoryDenyWriteExecute=yes`;
- `SystemCallFilter=@system-service`;
- `RestrictAddressFamilies=AF_UNIX AF_NETLINK`;
- `NoNewPrivileges=yes`, `RestrictSUIDSGID=yes`, `LockPersonality=yes`,
  `RestrictRealtime=yes`;
- `UMask=0077`, `LimitCORE=0`, `MemoryHigh=192M`, and `MemoryMax=256M`.

The full unit is `contrib/systemd/sessd.service`. A regression that makes the
service abort under the sandbox, or that produces a new MAC denial, fails the
VM job. The unit deliberately does not set `RuntimeMaxSec`; a runtime limit
would terminate a healthy daemon.
