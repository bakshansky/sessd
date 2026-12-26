<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Installing sessd

Installs the 0.1.0 release from a distribution package or from source. The
daemon runs as the unprivileged `sessd` account with zero Linux capabilities
and requires Linux >= 6.5 (`SO_PEERPIDFD`). SQLite is the sole authoritative
runtime store; sessd does not write wtmp, btmp, or lastlog.

For architecture, security, and operational details, see
[docs/README.md](docs/README.md).

## Packages

Native packages are provided for Debian/Ubuntu, Fedora/Rocky Linux/openSUSE,
Arch Linux, Alpine, Void Linux, Gentoo Linux, and Slackware. Each package:

- creates the `sessd` user and group;
- creates `/var/lib/sessd` (`0700 sessd:sessd`) and
  `/var/lib/sessd/spool` (`2770 root:sessd`);
- installs `/etc/sessd/sessd.conf` as the default configuration.

### Debian and Ubuntu

```sh
sudo apt install ./sessd_*.deb ./libpam-sessd_*.deb \
    ./sessd-clients_*.deb ./sessd-tools_*.deb
sudo systemctl enable --now sessd
```

The Debian package registers a `pam-auth-update` profile that adds
`session optional pam_sessd.so` to the PAM stack. See
[docs/usage/pam.md](docs/usage/pam.md) before enabling authfail.

### Fedora, Rocky Linux, and openSUSE

```sh
sudo dnf install ./sessd-*.rpm ./libpam-sessd-*.rpm \
    ./sessd-clients-*.rpm ./sessd-tools-*.rpm
sudo systemctl enable --now sessd
```

On openSUSE use `zypper install --allow-unsigned-rpm ./sessd-*.rpm ...`.
The RPM packages create the account in `%pre` and do not edit a PAM file.

### Arch Linux

```sh
sudo pacman -U ./sessd-*.pkg.tar.zst ./libpam-sessd-*.pkg.tar.zst \
    ./sessd-clients-*.pkg.tar.zst ./sessd-tools-*.pkg.tar.zst
sudo systemctl enable --now sessd
```

Arch installs the `lastlog2` client as `sessd-lastlog2` because util-linux
already own `/usr/bin/lastlog2`.

### Alpine

```sh
sudo apk add --allow-untrusted ./sessd-*.apk
sudo rc-update add sessd default
sudo rc-service sessd start
```

The APKBUILD installs separate `sessd-pam`, `sessd-clients`, `sessd-tools`, and
`sessd-doc` packages. BusyBox `login`, `su`, and `crond` do not call PAM; see
[docs/limitations.md](docs/limitations.md).

### Void Linux

```sh
sudo xbps-install -R /path/to/binpkgs sessd sessd-pam sessd-clients sessd-tools
sudo ln -s /etc/sv/sessd /var/service/sessd
sudo sv start sessd
```

### Gentoo

```sh
sudo USE='pam -systemd' emerge --ask sys-apps/sessd
sudo rc-update add sessd default
sudo rc-service sessd start
```

Use `sudo USE='pam systemd' emerge --ask sys-apps/sessd` for the systemd unit.

### Slackware

```sh
cd packaging/slackware
./sessd.SlackBuild
sudo installpkg /var/tmp/sessd-0.1.0-x86_64-1_sessd.txz
sudo /etc/rc.d/rc.sessd start
```

The native Slackware package is built without PAM and systemd. Add
`/etc/rc.d/rc.sessd start` to `/etc/rc.d/rc.local` for boot.

## Source install

Dependencies: Meson 0.61+, Ninja, a C11 compiler, `pkg-config`, SQLite 3.37+,
jansson 2.13+. PAM, libsystemd, and libaudit are optional.

```sh
meson setup build
ninja -C build
meson test -C build --print-errorlogs
sudo meson install -C build
```

Meson installs the binaries, man pages, systemd unit, tmpfiles, sysusers,
AppArmor profile, and `/etc/sessd/sessd.conf.example`. Create the active
config from the installed example or from the source tree:

```sh
sudo install -d -m 0755 /etc/sessd
sudo install -m 0644 /etc/sessd/sessd.conf.example /etc/sessd/sessd.conf
# or, before installing:
sudo install -m 0644 config/sessd.conf /etc/sessd/sessd.conf
```

Create the account and directories if the distribution package did not:

```sh
sudo systemd-sysusers contrib/sysusers.d/sessd.conf
sudo systemd-tmpfiles --create contrib/tmpfiles.d/sessd.conf
```

For a non-systemd host, create the group/user with the distribution tools and
apply the modes from [docs/operations/service.md](docs/operations/service.md).
The socket path must be `/run/sessd/io.sessd`, the default used by the PAM
module and clients.

## Start the service

```sh
sudo systemctl enable --now sessd     # systemd
sudo rc-update add sessd default      # OpenRC
sudo rc-service sessd start
sudo ln -s /etc/sv/sessd /var/service/sessd # runit
sudo sv start sessd
sudo /etc/rc.d/rc.sessd start         # Slackware
```

The daemon refuses to run as root and starts with zero Linux capabilities
(`CapInh=CapPrm=CapEff=CapBnd=CapAmb=0`, `NoNewPrivs=1`). It requires Linux
>= 6.5 for `SO_PEERPIDFD` at `accept(2)`. If it exits with a privilege error,
check the service user and `NoNewPrivileges=yes` in the unit or init script.

## Verify

Run the verification commands in
[docs/operations/service.md#verification](docs/operations/service.md#verification).
A login performed through a PAM-enabled service should appear in `who2` and
`last2`. If it does not, see
[docs/operations/troubleshooting.md](docs/operations/troubleshooting.md).

## PAM

PAM recording is opt-in except for the Debian/Ubuntu `pam-auth-update` profile.
The module never deny a login and keeps events in the spool when the daemon is
down. See [docs/usage/pam.md](docs/usage/pam.md) for the session line, the
authfail pair, and per-distribution service files.

## Upgrade and removal

Upgrade with the distribution package manager and restart the service. On open,
the daemon creates an empty database at schema version 1 and rejects a newer
schema with `-ENOTSUP`; state is preserved. See
[docs/operations/upgrade.md](docs/operations/upgrade.md).

Removal commands and state cleanup are in the package pages under
[docs/packaging/](docs/packaging/). A final removal deletes the database and
spool; back up `/var/lib/sessd` first if the history is needed.

## Limitations

Read [docs/limitations.md](docs/limitations.md) before deploying: Alpine PAM,
Alpine `last`, publickey failures, SELinux runtime coverage, aarch64 QEMU
validation, Slackware util-linux `setpriv`, replayed container PIDs, and the
offline legacy file formats.
