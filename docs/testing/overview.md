<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Testing overview

The project uses four layers:

| Layer | What it proves | Where it runs |
| :--- | :--- | :--- |
| Unit and integration | protocol, state machine, database, spool, clients | `meson test` locally and in rootless containers |
| Rootful integration | real PAM, pidfd PID monitor, chaos, load | disposable GitHub-hosted `ubuntu-latest` VM |
| VM and MAC tests | real systemd/logind, containerized sessd, enforcing AppArmor | disposable GitHub-hosted `ubuntu-latest` VMs |
| Cross and fuzzing | native aarch64 build and parser robustness | `ubuntu-24.04-arm`, libFuzzer |

## Meson suite

The default Meson suite covers protocol, state machine, database, spool, and
clients. Enumerate the registered tests with `meson test -C build --list`; the
suite split is described in
[unit-integration.md](unit-integration.md#build-and-run).

The registered count varies with build options. Two unit tests (`pam-stack`,
`pam`) build only when PAM is usable; `spool-replay` is always registered.
Four integration tests (`reload-sighup`, `two-phase-kill`,
`tools-integration`, `load-throughput`) and one unit test (`clients`) build only
when Python 3 is present. Two others (`daemon-detach-golden` and its unit
counterpart `daemon-detach`) are omitted from a ThreadSanitizer build. A plain
`meson test -C build` run executes every registered test in the default build.

Other environment-gated tests print an explicit SKIP
with a reason or fail closed when a required capability is missing; the CI log
retains the reason. The SKIP conventions and the rootful re-runs are described
in [unit-integration.md](unit-integration.md#integration-tests).

Other CI gates run the same suite under different configurations: ASan and
UBSan (`-Db_sanitize=address,undefined`), TSan (`-Db_sanitize=thread`, with a
10x timeout multiplier), and the `unit` suite under Valgrind through
`tests/integration/valgrind-wrapper.sh`. The audit-enabled build sets
`-Daudit=enabled`; the minimal build sets `-Dsystemd=disabled` and
`-Dpam=disabled`. Coverage runs serialize test execution with `--num-processes 1`.
The `aarch64-native` job runs the
default Meson suite on GitHub-hosted `ubuntu-24.04-arm`.

See [unit-integration.md](unit-integration.md) for commands and the test
inventory.

## Distribution matrix

Packages and runtime smoke tests cover the distributions listed in
[release.md#supported-platforms](../development/release.md#supported-platforms).

Each package test installs, starts, checks `sessd --version`, exercises the
clients, verifies the `sessd` account and zero-capability privilege model, and
removes the package while checking state and PAM cleanup.

## Rootful and VM coverage

Rootful GitHub-hosted VMs provide Linux >= 6.5 for `SO_PEERPIDFD`-based PID
monitoring with no daemon capabilities and real PAM stacks for `sshd`, `su`,
`login`, and `cron`. The `live-systemd-vm` job provides systemd PID 1, logind, and the full sandbox; `containerized-sessd`
and `sandbox-mac` are separate `ci-deep.yml` jobs. All of them run on
disposable GitHub-hosted runners and are skipped for fork pull requests.
AppArmor is verified by `sandbox-mac`; CI exercises AppArmor only (see
[CI coverage notes](../development/ci.md#coverage-notes)). The shipped SELinux
module is an example that no package installs or enforces; see
[limitations.md](../limitations.md).

## aarch64

The native aarch64 CI gate and the local cross/QEMU/ABI tools are described in
[aarch64.md](aarch64.md).

## Fuzzing and performance

libFuzzer covers the legacy wtmp/btmp parser, PAM spool JSON, INI configuration,
and Varlink JSON/dispatch. A 60-second smoke pass runs in `ci-deep.yml`; a manual
30-minute dispatch runs each harness in `fuzz.yml`. See [fuzzing.md](fuzzing.md).

The 1M-session fixture (2M wtmp records, about 768 MB) is the performance gate
for query latency, startup, migration, and RSS. See
[performance.md](performance.md).
