# sessd documentation

`sessd` is a session-tracking daemon. It replaces the classic
`utmp`/`wtmp`/`btmp`/`lastlog` data paths with a transactional SQLite journal,
a PAM collector, and a session-oriented Varlink API. It is Y2038-safe: session
times are 64-bit microseconds, not the 32-bit fields of the legacy files.

**Status:** 0.1.0 is the first public release.

The daemon runs as the unprivileged `sessd` account, never as root. It require
only `CAP_NET_ADMIN` and `CAP_SYS_PTRACE`; the systemd unit, OpenRC script,
runit service, and distributor packages install those capabilities explicitly.

## Start here

- [Installing and running sessd](../INSTALL.md) -- packages, service setup, PAM
  opt-in, and first checks.
- [Architecture](architecture.md) -- components, write path, read path, storage,
  PID monitor, live state, and configuration reload.
- [Security](security.md) -- threat model, capabilities, sandboxing, auditd,
  authorization, and spool permissions.
- [Limitations](limitations.md) -- what does not work in 0.1.0 and why.
- [Changelog](../CHANGELOG.md) -- 0.1.0 features, fixes, and security notes.

## Usage

- [Clients](usage/clients.md) -- `last2`, `who2`, `lastlog2`, `lastb2`, JSON
  output, filters, and offline wtmp/btmp reading.
- [Configuration](usage/configuration.md) -- `sessd.conf` keys, defaults, and
  SIGHUP reload behavior.
- [PAM integration](usage/pam.md) -- session hook, authfail observer, and the
  service-specific configuration.
- [Migration](usage/migration.md) -- importing binary wtmp/btmp/lastlog and
  SQLite wtmpdb/lastlog2 data.

## Operations

- [Service management](operations/service.md) -- systemd, OpenRC, runit, and
  Slackware `rc.sessd`.
- [Troubleshooting](operations/troubleshooting.md) -- startup failures, PAM
  fallback, degraded database, and client errors.
- [Upgrade](operations/upgrade.md) -- package upgrades, schema handling, and
  service restarts.
- [Integrity and maintenance](operations/integrity.md) -- `sessd-inspect`,
  `--integrity-check`, `--stats`, and `--vacuum`.

## Testing

- [Testing overview](testing/overview.md) -- strategy, test counts, and the
  distribution matrix.
- [Unit and integration tests](testing/unit-integration.md) -- `meson test`,
  suites, rootless and rootful runs.
- [VM, AppArmor, and SELinux](testing/vm-mac.md) -- systemd VM tests and
  mandatory-access-control checks.
- [Fuzzing](testing/fuzzing.md) -- libFuzzer harnesses, smoke runs, and the
  nightly corpus.
- [Performance](testing/performance.md) -- the 1M-session fixture and latency
  budgets.
- [aarch64](testing/aarch64.md) -- cross-build, qemu-user, qemu-system, and ABI
  checks.

## Development

- [Contributing](development/contributing.md) -- workflow, review rules, and
  commit expectations.
- [Coding style](development/coding-style.md) -- C conventions, ownership, error
  handling, and Doxygen rules.
- [Building](development/build.md) -- dependencies, Meson options, tests, and
  the reproducible release tarball.
- [Release process](development/release.md) -- the `v0.1.0` checklist.
- [CI](development/ci.md) -- self-hosted runners, containers, VMs, and QEMU.
- [TSan and FORTIFY](development/tsan-fortify.md) -- why TSan builds disable
  FORTIFY and how to reproduce it.

## Packaging

- [Arch Linux](packaging/arch.md)
- [Alpine Linux](packaging/alpine.md)
- [Debian and Ubuntu](packaging/debian.md)
- [Fedora, Rocky Linux, and openSUSE](packaging/rpm.md)
- [Void Linux](packaging/void.md)
- [Gentoo](packaging/gentoo.md)
- [Slackware](packaging/slackware.md)
- [Cross-build for aarch64](packaging/cross-aarch64.md)

## Protocol and man pages

- [io.sessd protocol](protocol.varlink) -- the Varlink interface.
- [org.varlink.service extension](service.varlink) -- `GetInfo` and
  `api_version`.
- Man pages: [sessd(8)](man/sessd.8), [sessd.conf(5)](man/sessd.conf.5),
  [pam_sessd(8)](man/pam_sessd.8), [last2(1)](man/last2.1),
  [who2(1)](man/who2.1), [lastlog2(1)](man/lastlog2.1),
  [lastb2(1)](man/lastb2.1), [sessd-migrate(8)](man/sessd-migrate.8), and
  [sessd-inspect(8)](man/sessd-inspect.8).

Architecture decisions is recorded in [adr/](adr/).
