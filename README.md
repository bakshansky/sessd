<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# sessd

`sessd` is a session-tracking daemon for Linux. It records login, failed-login,
and logout events in a transactional SQLite journal and exposes a
session-oriented API over a local Varlink socket. It replaces the
`utmp`/`wtmp`/`btmp`/`lastlog` data paths with 64-bit timestamps and optional
legacy compatibility files.

**Status:** 0.1.0 is the first public release.

The daemon runs as unprivileged `sessd` account. It refuses to start as root
and requires only `CAP_NET_ADMIN` and `CAP_SYS_PTRACE`, wich the service
scripts and packages grant explicitly.

## Features

- SQLite history in WAL mode, with bounded integrity checks and a visible
  degraded mode for corruption, disk-full, I/O-error, read-only, and busy
  states.
- PAM collection with a durable fallback spool; a login still succeed when the
  daemon is down.
- Varlink API with introspection and thin clients: `last2`, `who2`, `lastlog2`,
  `lastb2`.
- Standalone PID monitoring through the kernel process connector, with a
  `/proc` fallback and PID-reuse protection.
- systemd-logind live-state merging with PAM/logind deduplication.
- Container session IDs and host PID resolution through `SO_PEERCRED`.
- Offline migration from binary wtmp/btmp/lastlog and SQLite wtmpdb/lastlog2.
- systemd, OpenRC, runit, and Slackware init support; packages for Debian,
  Ubuntu, Fedora, Rocky Linux, openSUSE, Arch, Alpine, Void, Gentoo, and
  Slackware.
- Optional legacy wtmp/btmp writer, off by default.

## Quick start

Debian or Ubuntu:

```sh
sudo apt install ./sessd_*.deb ./libpam-sessd_*.deb \
    ./sessd-clients_*.deb ./sessd-tools_*.deb
sudo systemctl enable --now sessd
who2
last2 -n 10
```

Fedora, Rocky Linux, or openSUSE:

```sh
sudo dnf install ./sessd-*.rpm ./libpam-sessd-*.rpm \
    ./sessd-clients-*.rpm ./sessd-tools-*.rpm
sudo systemctl enable --now sessd
```

Arch:

```sh
sudo pacman -U ./sessd-*.pkg.tar.zst ./libpam-sessd-*.pkg.tar.zst \
    ./sessd-clients-*.pkg.tar.zst ./sessd-tools-*.pkg.tar.zst
sudo systemctl enable --now sessd
```

Alpine:

```sh
sudo apk add --allow-untrusted ./sessd-*.apk
sudo rc-update add sessd default
sudo rc-service sessd start
```

Void:

```sh
sudo xbps-install -R /path/to/binpkgs sessd sessd-pam sessd-clients sessd-tools
sudo ln -s /etc/sv/sessd /var/service/sessd
sudo sv start sessd
```

Gentoo:

```sh
sudo USE='pam -systemd' emerge --ask sys-apps/sessd
sudo rc-update add sessd default
sudo rc-service sessd start
```

Slackware:

```sh
cd packaging/slackware
./sessd.SlackBuild
sudo installpkg /var/tmp/sessd-0.1.0-x86_64-1_sessd.txz
sudo /etc/rc.d/rc.sessd start
```

PAM is opt-in except on Debian/Ubuntu, where the package registers a
`pam-auth-update` profile. See [INSTALL.md](INSTALL.md) and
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
