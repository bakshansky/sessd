<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# SELinux policy

This policy is a reference example. Build and load it yourself on an
SELinux-enabled host. See [limitations.md](../../docs/limitations.md) and
[security.md](../../docs/security.md).

The module defines the daemon domain (`sessd_t`), state types for
`/var/lib/sessd`, the spool, `/run/sessd`, and configuration, and grants UNIX
sockets and read access to `/proc`; the daemon runs with no capabilities, no
netlink sockets, and no ptrace.

## Build and load manually

Requires `selinux-policy-devel` and `policycoreutils-python-utils`:

```sh
checkmodule -M -m -o sessd.mod sessd.te
semodule_package -o sessd.pp -m sessd.mod
sudo semodule -i sessd.pp
sudo semanage fcontext -a -t sessd_exec_t /usr/sbin/sessd
sudo semanage fcontext -a -t sessd_exec_t /usr/bin/sessd
sudo semanage fcontext -a -t sessd_etc_t '/etc/sessd/sessd\.conf(\.example)?'
sudo semanage fcontext -a -t sessd_var_lib_t '/var/lib/sessd(/.*)?'
sudo semanage fcontext -a -t sessd_spool_t '/var/lib/sessd/spool(/.*)?'
sudo semanage fcontext -a -t sessd_var_run_t '/run/sessd(/.*)?'
sudo restorecon -Rv /usr/sbin/sessd /usr/bin/sessd /etc/sessd /var/lib/sessd /run/sessd
```

Verify with `ausearch -m avc -c sessd` after starting the service.

Maintainers: sessd maintainers <sessd@example.com>.
