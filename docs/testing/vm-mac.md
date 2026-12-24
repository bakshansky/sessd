<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# VM, AppArmor, and SELinux

Rootful containers can run systemd as PID 1 and logind, but they cannot provide
a full boot. CI uses disposable GitHub-hosted `ubuntu-latest` VMs that run
systemd as PID 1. They are ephemeral: each job gets a fresh VM, root is
available via `sudo -n`, and there are no self-hosted runners, sudoers rules,
or `ops/` provisioning tree.

## Systemd VM checks

The `ci-deep.yml` `live-systemd-vm` job runs on a disposable GitHub-hosted
`ubuntu-latest` VM with systemd PID 1 and covers:

- `systemd-privileges` -- exact capability-mask check with `sessd.service`
  installed under the full unit sandbox;
- `live-state-systemd` -- logind restart and kill/restore, `NameOwnerChanged`
  in both directions, PAM/logind deduplication, `machinectl`, and idle hints
  where the environment supports them.

The `ci-deep.yml` `containerized-sessd` job checks a host-PID container login
closed through netlink and the private-PID-namespace warning without
`--pid=host`; the `sandbox-mac` job checks AppArmor enforcement for the running
daemon. The package matrix (`matrix-manifest`, `aarch64-native`,
`musl-build-test`) and the `coverage-vm-live-state` coverage of
`src/live_state_systemd.c` also run in `ci-deep.yml` on GitHub-hosted runners.
The tests restore the PAM files and transient units they touch in their cleanup
paths. The checks are rootful and gated:

| Gate | What it selects | Behavior without the gate |
| :--- | :--- | :--- |
| `SESSD_SYSTEMD_TEST=1` | Meson `systemd-privileges` test | exits 77 (Meson SKIP) |
| `SESSD_SANDBOX_TEST=1` | `systemd_sandbox_vm.sh` | prints SKIP, exits 0 |
| `SESSD_MAC_TEST=1` | `mac_test_vm.sh` | prints SKIP, exits 0 |

The exact workflow is
[`.github/workflows/ci-deep.yml`](../../.github/workflows/ci-deep.yml);
the workflow list and runner roles are in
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

The `ci-deep.yml` `sandbox-mac` job installs `apparmor` and `apparmor-utils`,
enables AppArmor with `sudo -n systemctl enable --now apparmor.service`, and
fails closed unless `aa-status --enabled` reports an enforcing AppArmor LSM. It
then runs `systemd_sandbox_vm.sh` and `mac_test_vm.sh`, which opens a real PAM
session and fails on any new `apparmor="DENIED"` record for the daemon. The
`mac-result.json` / `sandbox-mac.out` anti-SKIP gate requires the
`mac-test: ok` marker with `apparmor=1`. This is the AppArmor CI gate.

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

The SELinux policy is an example that no package installs or enforces; see
[limitations.md#selinux-policy-is-an-example](../limitations.md#selinux-policy-is-an-example).
CI exercises AppArmor only; see
[CI coverage notes](../development/ci.md#coverage-notes).

## Sandbox properties exercised

The `sandbox-mac` job starts `sessd.service` with the unit sandbox:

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
`sandbox-mac` job. The unit deliberately does not set `RuntimeMaxSec`; a runtime
limit would terminate a healthy daemon.
