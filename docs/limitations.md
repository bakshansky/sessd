<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Limitations

This is the complete list of known 0.1.0 limitations. They are deliberate
boundaries, not undocumented regressions. Each item states one thing that does
not work and what to use instead.

## Alpine PAM

BusyBox `login`, `su`, and `crond` do not call PAM. `pam_sessd.so` therefore
cannot record sessions created by those binaries, even when the module is
installed and configured.

Use one of:

- a PAM-enabled service such as an `openssh-server` build that calls PAM;
- direct Varlink clients (`last2`, `who2`, `lastlog2`, `lastb2`) against the
  daemon;
- a non-BusyBox login stack.

Debian and the RPM distributions are the primary PAM targets. See
[usage/pam.md](usage/pam.md).

## Alpine `last`

BusyBox `last` uses a 400-byte utmp layout and cannot read the 384-byte
historical wtmp files read by sessd's offline clients. The portable client is
`last2`:

```sh
last2
last2 -f /var/log/wtmp
```

On Alpine, use the SQLite history through `last2` directly, or inspect an
external historical file with `last2 -f`.

## Publickey failures are not recorded

OpenSSH does not invoke PAM authentication for publickey logins. The authfail
hook records password and keyboard-interactive failures, but a failed publickey
attempt never reaches PAM and therefore does not appear in `lastb2`.

## Varlink is a compatible subset

The in-tree protocol is a Varlink-compatible subset: NUL-terminated JSON
frames, introspection, the standard error envelope, and `api_version = 1`. It is
not a complete implementation of every Varlink feature. Standard tooling such as
`varlinkctl` works for introspection and calls; advanced reference-features is
out of scope. See [ADR-0002](adr/0002-varlink-transport.md).

## SELinux policy is an example

The SELinux policy in `contrib/selinux/` is a reference example, not a policy
that any package installs or enforces; the build does not compile `sessd.te`.
On an SELinux system the daemon runs in the default domain until the operator
builds and loads the module. CI verifies the AppArmor profile in the
`ci-deep.yml` `sandbox-mac` job; see
[CI coverage notes](development/ci.md#coverage-notes) and
[testing/vm-mac.md](testing/vm-mac.md).

## aarch64

CI tests aarch64 natively on GitHub-hosted `ubuntu-24.04-arm` (full Meson
suite, no QEMU or guest image). Local developer tools for cross-building,
`qemu-user`, `qemu-system-aarch64`, and `pahole` ABI comparison are retained;
see [testing/aarch64.md](testing/aarch64.md). Physical aarch64 hardware outside
that hosted runner is not part of release validation.

## Slackware service startup

The native Slackware package starts the daemon with `setpriv` from util-linux
to drop to the `sessd` account and set `NoNewPrivileges=yes`. A system without
`setpriv` (very old util-linux) cannot use the packaged `rc.sessd` script as
shipped. Install a current util-linux, or start the daemon through an
equivalent unprivileged wrapper.

## Replayed container logins lose the host PID

A live container login is closed through the host PID from `SO_PEERCRED`. If
the daemon was down and the login was replayed from the spool, the original
peer process no longer exists. The event stores `pid = 0` and is not closed by
the PID monitor; it waits for a PAM logout or retention.

A containerized daemon must run with `--pid=host` to see host PIDs. Without it,
the daemon logs a private-PID-namespace warning and cannot track live
container sessions.

## Linux >= 6.5 required

The daemon obtains the peer pidfd with `SO_PEERPIDFD` at `accept(2)` and polls
it for process exit. Linux >= 6.5 is required; older kernels fail startup.

## Offline legacy formats

External historical wtmp/btmp/lastlog files use a fixed 384-byte (wtmp/btmp) or
292-byte (lastlog) layout with 32-bit seconds. `sessd-migrate`, `last2 -f`, and
`lastb2 -f` read them offline; sessd never writes these files. SQLite history
and all live sessd clients use 64-bit microseconds and are not limited to the
2106 boundary of the legacy formats.

## Read visibility

The public read methods (`Who`, `Last`, `Lastlog`, `Status`) expose the full
session list to any local user, matching classic `who` and `last`. There is no
per-user read filtering.

## Database encryption and repair

`history.db` is not encrypted at rest. Corruption, disk-full, read-only, and
busy states enter a sticky degraded mode; recovery requires an administrator to
free space or move the database aside and restart. There is no automatic repair.
`auto_vacuum` is also off, so reclaiming free pages is a manual
`sessd-inspect --vacuum` step. See
[operations/integrity.md](operations/integrity.md).
