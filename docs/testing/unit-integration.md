<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Unit and integration tests

## Build and run

```sh
meson setup build
ninja -C build
meson test -C build --print-errorlogs
```

Fast unit only:

```sh
meson test -C build --suite unit
```

Heavy unit (1M UUID generation):

```sh
meson test -C build --suite unit-heavy
```

Integration only:

```sh
meson test -C build --suite integration
```

A single test:

```sh
meson test -C build 'sessd:dispatch' --print-errorlogs
```

`meson test -C build --list` reports the registered suite composition. The
suite split is also available through `--suite unit`, `--suite unit-heavy`, and
`--suite integration`.

## Unit tests

| Executable | Covers |
| :--- | :--- |
| `log` | priorities, syslog/stderr mirror, structured JSON, audit records (`HAVE_AUDIT`) |
| `cli`, `cli-main` | option parsing and usage errors |
| `main-helpers`, `daemon-run` | path helpers, privilege gate, lifecycle, signals, detach |
| `dispatch` | every Varlink method, authorization, validation, OOM injection |
| `db` | schema, migrations, queries, degraded mode, corruption, vacuum |
| `session` | PENDING/CONFIRMED/CLOSED, idempotency, timeout, boot recovery |
| `config` | INI parsing, defaults, invalid values, reload keys |
| `varlink` | framing, limits, introspection, peers |
| `pid-monitor` | netlink parser, /proc fallback, PID reuse and start ticks |
| `maintenance` | abort expired, boot mismatch, prune batches |
| `pam-stack`, `pam` | real PAM stack, spool, replay, `api_version=1`, container identity |
| `spool-replay` | file ordering, corrupt input, read errors, quotas, atomic publish |
| `shadow` | 384-byte layout, logrotate, skip past unsigned 32-bit (2106) |
| `live-state` | standalone/systemd merge, dedup, outage handling |
| `clients`, `client-common`, `client-timestamp` | output, filters, JSON, timestamp parsing |
| `util`, `util-wtmp` | strings, time, UUIDv7, legacy record parsing |

The unit suite uses injectable operation tables and linker `--wrap` hooks; it
does not need root, a real login service, systemd, or netlink privileges.

## Integration tests

The integration suite runs real binaries and sockets in a temporary directory:

- daemon lifecycle, detach, SIGHUP reload, two-phase kill;
- Varlink introspection and golden output for `last2`, `who2`, `lastlog2`,
  `lastb2`, `sessd-inspect`, and migration;
- live-state and container/PID namespace behavior;
- `db-permissions` (root and the `sessd` group needed; skips otherwise);
- `pid-monitor-netlink` (rootful, `CAP_NET_ADMIN`);
- chaos: DB corruption and disk full (`SESSD_CHAOS_TEST=1`);
- reload, two-phase kill (`SESSD_RELOAD_TEST=1`, `SESSD_2PC_TEST=1`);
- load throughput (`SESSD_LOAD_TEST=1`);
- PAM through a real service stack.

The `reload-sighup` test checks the runtime reload behavior described in
[configuration.md](../usage/configuration.md#sighup-reload); the normative
semantics are in `sessd.conf(5)`.

Tests that cannot run print `SKIP` with a reason or fail closed when a required
capability is missing. Two Meson gates return exit 77, which Meson reports as
SKIP: `systemd-privileges` and `pid-monitor-netlink`. Other env-gated tests
print a SKIP message and exit 0. A skip is not a silent pass: the CI log keeps the
reason, and rootful jobs re-run the gated tests with the environment set. For
example `systemd-privileges` gets `SESSD_SYSTEMD_TEST=1` when built with
`-Dsystemd=enabled`.

## Sanitizers and Valgrind

```sh
meson setup build-san --buildtype=debugoptimized \
    -Db_sanitize=address,undefined -Db_lundef=false
ninja -C build-san
meson test -C build-san --print-errorlogs
```

Thread sanitizer:

```sh
meson setup build-tsan -Db_sanitize=thread -Db_lundef=false
ninja -C build-tsan
meson test -C build-tsan --print-errorlogs
```

TSan builds disable FORTIFY; see [../development/tsan-fortify.md](../development/tsan-fortify.md).
Valgrind runs the unit suite under
`tests/integration/valgrind-wrapper.sh` via `meson test --wrap`.

The Linux audit backend is optional at build time. The `audit-enabled` CI job
configures `-Daudit=enabled`, asserts that the log test binary was compiled with
`-DHAVE_AUDIT=1` and links the `--wrap=audit_*` symbols, then runs the full
suite. This prevents an auto-detection miss from turning the audit record test
into a no-op.

## Rootful tests

These tests need a root runner. Start the daemon through the packaged service
or a capability wrapper, not as plain root. The relevant tests are:

- `pid-monitor-netlink` -- `tests/integration/test_pid_monitor_netlink.c` drives
  the real `sessd_pid_monitor_default_ops()` netlink open/receive path and needs
  `CAP_NET_ADMIN` plus host netlink;
- `pam-pid-namespace` -- `tests/integration/pam_pid_namespace.sh` creates a
  private PID namespace; it self-skips when the runner cannot (it exits 0 with
  a SKIP message rather than 77);
- `db-permissions` -- `tests/integration/db_permissions.sh` needs root, the
  `sessd` account/group (override with `SESSD_TEST_USER`), and `setpriv` or
  `runuser` to run the daemon as `sessd`;
- `pam` -- real PAM stacks for `sshd`, `su`, `login`, `cron`;
- `chaos-*` and `load-throughput` -- rootful container with mount/netlink
  capabilities.

The package test scripts are separate from Meson and run in distribution
containers; see [../packaging/](../packaging/).
