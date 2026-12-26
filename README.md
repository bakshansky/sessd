<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# sessd

`sessd` is a session-tracking daemon for Linux. It records login, failed-login,
and logout events in a transactional SQLite journal and exposes a
session-oriented API over a local Varlink socket. It replaces the
`utmp`/`wtmp`/`btmp`/`lastlog` data paths with 64-bit timestamps. SQLite is
the sole authoritative runtime store; sessd does not write wtmp, btmp, or
lastlog, and PAM/native tools continue to maintain them. Existing legacy files
are read offline only.

**Status:** 0.1.0 is the first public release.

The daemon runs as an unprivileged `sessd` account, refuses to start as root,
and requires Linux >= 6.5 (`SO_PEERPIDFD`) with zero Linux capabilities
(`CapInh=CapPrm=CapEff=CapBnd=CapAmb=0`, `NoNewPrivs=1`).

## Features

- SQLite history in WAL mode, with bounded integrity checks and a visible
  degraded mode for corruption, disk-full, I/O-error, read-only, and busy
  states.
- PAM collection with a durable fallback spool; a login still succeed when the
  daemon is down.
- Varlink API with introspection and thin clients: `last2`, `who2`, `lastlog2`,
  `lastb2`.
- Peer pidfd PID monitoring through `SO_PEERPIDFD` at `accept(2)`, polled for
  process exit with zero capabilities and no PID-reuse heuristics.
- systemd-logind live-state merging with PAM/logind deduplication.
- Container session IDs; host PID resolution through `SO_PEERCRED`.
- Offline import from binary wtmp/btmp/lastlog and SQLite wtmpdb/lastlog2;
  offline inspection of external historical files with `last2 -f`/`lastb2 -f`.
- systemd, OpenRC, runit, and Slackware init support; packages for Debian,
  Ubuntu, Fedora, Rocky Linux, openSUSE, Arch, Alpine, Void, Gentoo, and
  Slackware.
- SQLite is the sole authoritative runtime store; no legacy wtmp/btmp writer.

## Quick start

Debian or Ubuntu: install the packages from
[INSTALL.md#debian-and-ubuntu](INSTALL.md#debian-and-ubuntu), then run:

```sh
sudo systemctl enable --now sessd
who2
last2 -n 10
```

For Fedora, Rocky Linux, openSUSE, Arch, Alpine, Void, Gentoo, and Slackware,
see [INSTALL.md](INSTALL.md). The local Slackware build example in
[INSTALL.md#slackware](INSTALL.md#slackware) ends with
`installpkg /var/tmp/sessd-0.1.0-x86_64-1_sessd.txz`.

The `0.1.0` in that path comes from `meson.build` (`version:`); derive it with
`tools/dev/version.sh get product` and verify version parity with
`tools/dev/version.sh check`.

PAM setup is in [INSTALL.md](INSTALL.md) and
[docs/usage/pam.md](docs/usage/pam.md).

## Documentation

- [Documentation index](docs/README.md)
- [Installing and running sessd](INSTALL.md)
- [Architecture](docs/architecture.md)
- [Security model](docs/security.md)
- [Limitations](docs/limitations.md)
- [Clients](docs/usage/clients.md)
- [Configuration](docs/usage/configuration.md)
- [Service management](docs/operations/service.md)
- [Testing](docs/testing/overview.md)
- [Building](docs/development/build.md)
- [Packaging](docs/README.md#packaging)
- [Architecture decisions](docs/adr/README.md)
- [Protocol](docs/protocol.varlink)

## License

Dual-licensed under MIT OR Apache-2.0, at your option. Full texts in
[LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE), and the
copyright attribution in [NOTICE](NOTICE).
