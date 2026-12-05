<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Testing overview

The project uses four layers:

| Layer | What it proves | Where it runs |
| :--- | :--- | :--- |
| Unit and integration | protocol, state machine, database, spool, clients | `meson test` locally and in rootless containers |
| Rootful integration | real PAM, netlink PID monitor, chaos, load | rootful container |
| VM and package tests | real systemd/logind, distribution installs, AppArmor/SELinux | self-hosted Forgejo systemd VM and distribution containers |
| Cross and fuzzing | aarch64 ABI and parser robustness | qemu-user, qemu-system, libFuzzer |

## Meson suite

The suite has **48 tests** on a default Linux build:

- 22 unit tests (`--suite unit`);
- 1 heavy unit test (`--suite unit-heavy`);
- 25 integration tests (`--suite integration`).

The count varies with build options, but totals 48 on a default Linux build. Two unit
tests (`pam-stack`, `pam`) build only when PAM is usable; two more
(`spool-replay`, `shadow`) need `shadow_enabled`. Four integration tests
(`reload-sighup`, `two-phase-kill`, `tools-integration`, `load-throughput`) and
one unit test (`clients`) build only when Python 3 is present. Two others
(`daemon-detach-golden` and its unit counterpart `daemon-detach`) are omitted
from a ThreadSanitizer build. A plain `meson test -C build` run executes all
48 tests in the default build.

In the rootless CI job the result is 46 OK and 2 SKIP: `systemd-privileges` and
`pid-monitor-netlink` exit 77 (Meson's SKIP status), so a gated test is never
counted as a false pass. Other environment-gated tests print an explicit SKIP
with a reason or fail closed when a required capability is missing; the CI log
retains the reason. The rootful integration job runs `pid-monitor-netlink`
directly and fails if it skips, and `systemd-privileges` is authoritative only
under the systemd VM's sudoers wrapper.

Other CI gates run the same suite under different configurations: ASan and
UBSan (`-Db_sanitize=address,undefined`), TSan (`-Db_sanitize=thread`, with a
10x timeout multiplier), and the `unit` suite under Valgrind through
`tests/integration/valgrind-wrapper.sh`. The audit-enabled build sets
`-Daudit=enabled`; the minimal build sets `-Dshadow=disabled`,
`-Dsystemd=disabled`, and `-Dpam=disabled`. Coverage runs serialize test
execution with `--num-processes 1`. The aarch64 `qemu-system` job runs the
full suite in a Debian 13 guest; its workflow comment says 44 tests, which is
stale.

See [unit-integration.md](unit-integration.md) for commands and the test
inventory.

## Distribution matrix

Packages and runtime smoke tests cover:

- Debian 12/13 and Ubuntu 22.04/24.04;
- Fedora 42, Rocky Linux 10, openSUSE Tumbleweed;
- Arch Linux;
- Alpine 3.22 (musl, OpenRC);
- Void Linux (runit);
- Gentoo Linux (OpenRC and systemd);
- Slackware 15.0 (sysvinit, native package without PAM/systemd).

Each package test installs, starts, checks `sessd --version`, exercises the
clients, verifies the `sessd` account and capabilities, and removes the package
while checking state and PAM cleanup.

## Rootful and VM coverage

Rootful containers provide `CAP_NET_ADMIN` for the netlink PID monitor and
real PAM stacks for `sshd`, `su`, `login`, and `cron`. The systemd VM provides
PID 1, logind, and the full sandbox; it runs the live-state, containerized, and
package jobs. VM jobs run on self-hosted Forgejo runners and are skipped for
fork pull requests. AppArmor is verified on Debian. SELinux runtime
verification is limited to Fedora environments, and the shipped SELinux
module is an example that no package installs or enforces; see
[../limitations.md](../limitations.md).

## aarch64

The aarch64 work has three gates:

1. cross-build and unit tests under `qemu-user`;
2. the full Meson suite in a `qemu-system-aarch64` Debian 13 guest;
3. `pahole` comparison of the legacy 384-byte structures.

See [aarch64.md](aarch64.md).

## Fuzzing and performance

libFuzzer covers the legacy wtmp/btmp parser, PAM spool JSON, INI configuration,
and Varlink JSON/dispatch. A 60-second smoke pass runs in CI; a scheduled
8-hour pass runs each harness. See [fuzzing.md](fuzzing.md).

The 1M-session fixture (2M wtmp records, about 768 MB) is the performance gate
for query latency, startup, migration, and RSS. See
[performance.md](performance.md).
