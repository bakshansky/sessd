<!--
SPDX-FileCopyrightText: 2026 Roman Bakshansky
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# MAC / sandbox host setup (systemd-vm role)

The `sandbox-mac` job in `.github/workflows/ci-slow.yml` needs a **real
enforcing LSM** on the host. This cannot be enabled from a role script: it is
bootloader + init state (see
[ci.md#remaining-work](../../../docs/development/ci.md#remaining-work)). The role script (`ops/runners/roles/systemd-vm.sh`)
only verifies these prerequisites and prints the exact steps in section 4.

## 1. Pick one primary LSM (AppArmor OR SELinux)

AppArmor and SELinux are **mutually exclusive** as the primary LSM
(`security=...` selects one). CI accepts either one enforcing.

### Debian/Ubuntu path - AppArmor (primary)

```sh
# /etc/default/grub:
GRUB_CMDLINE_LINUX_DEFAULT="... apparmor=1 security=apparmor"
update-grub
reboot
# after reboot:
systemctl enable --now apparmor.service
aa-status --enabled                 # must succeed
test -d /sys/kernel/security/apparmor
```

### Fedora/RHEL path - SELinux

```sh
# /etc/default/grub:
GRUB_CMDLINE_LINUX_DEFAULT="... security=selinux selinux=1 enforcing=1"
update-grub
# /etc/selinux/config: SELINUX=enforcing
reboot
getenforce                          # must print "Enforcing"
test -d /sys/fs/selinux
```

## 2. Securityfs

`/sys/kernel/security` (securityfs) must be mounted - systemd mounts it by
default. Verify:

```sh
cat /sys/kernel/security/lsm | tr ',' '\n' | grep -Eq '^(apparmor|selinux)$'
```

## 3. Userspace tooling (provisioning-time, not test-time)

```sh
apt-get install -y --no-install-recommends \
  apparmor apparmor-utils \
  policycoreutils policycoreutils-python-utils \
  selinux-policy-dev make auditd
```

- AppArmor: `apparmor_parser`, `aa-status`, `contrib/apparmor/usr.sbin.sessd`
- SELinux: `getenforce`, `semodule`, `restorecon`,
  `/usr/share/selinux/devel/Makefile`, `contrib/selinux/sessd.te`
- `auditd` is optional; it gives AVC evidence in `/var/log/audit/audit.log`
  (fallback: `journalctl -k`).

## 4. Verify cheat-sheet (run before applying the role)

```sh
cat /proc/cmdline | tr ' ' '\n' | grep -E 'apparmor|security|selinux|enforcing'
test -d /run/systemd/system && systemctl is-system-running   # running|degraded
cat /sys/kernel/security/lsm | tr ',' '\n' | grep -Eq '^(apparmor|selinux)$'
test -e /sys/kernel/security/apparmor && aa-status --enabled
getenforce                          # Enforcing on the SELinux path
command -v apparmor_parser aa-status getenforce semodule restorecon make
test -f /usr/share/selinux/devel/Makefile
test -x /usr/local/bin/live-state-systemd.sh
podman info --format '{{.Store.GraphRoot}}'   # /var/lib/containers
```

## 5. containerized-sessd host notes

The `containerized-sessd` job runs sessd in a rootful Podman container with
`--pid=host --network=host`:

- **PID/network isolation is dropped** - the container sees the
  host PID namespace and network stack. Only run this on a dedicated,
  trusted `systemd-vm` runner (the job has the fork-PR + dispatch ref guard).
- **`CAP_NET_ADMIN` is required** (netlink process connector);
  **`CAP_SYS_ADMIN` is NOT required** by sessd.
- **SELinux conflict**: with SELinux Enforcing, `--pid=host`/`--network=host`
  need `spc_t` or `--security-opt label=disable`. The test script does not
  pass that flag today - prefer running `containerized-sessd` on an
  AppArmor-hosted VM, or add the label option to `tests/integration/sessd_containerized.sh`.
- Egress to `docker.io` (and `ghcr.io` for images) is required for
  `podman build --pull=missing`.

## 6. Anti-SKIP wiring

`tests/integration/sandbox_mac_vm.sh` runs standalone scripts and builds into a
temporary `$WORK/source/build-mac` that is removed on cleanup - it does **not**
produce `build-mac/meson-logs/testlog.json`. The `sandbox-mac` CI job therefore tees
the wrapper output to `sandbox-mac.out` and asserts the real markers
(`mac-test: ok` + `apparmor=1`/`selinux=1`). Do not point the gate at a Meson
testlog that is never created.
