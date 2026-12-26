<!--
SPDX-FileCopyrightText: 2026 Roman Bakshansky
SPDX-License-Identifier: MIT OR Apache-2.0
-->

# Shared packaging conventions

These conventions apply to every distribution package in `docs/packaging/`.
Each distro page links here instead of repeating them. Distro-specific
exceptions stay on the distro page.

## Source tarball

Build from this tree: `bash tools/dev/make-dist.sh build-dist`. Do not download
a release tarball; the script reads the version from `meson.build` and uses
`git archive`, so the tarball is local and changes with the tree. See
[release.md](../development/release.md) for the release contract and
[tools/dev/README.md](../../tools/dev/README.md) for implementation details.

## Binary packages

Every package set is split so that the daemon, PAM module, clients and tools
can be installed independently:

| Package | Content |
| :--- | :--- |
| `sessd` | daemon, config example, service units, AppArmor profile |
| `libpam-sessd` | `pam_sessd.so` |
| `sessd-clients` | `last2`, `lastb2`, `who2`, `lastlog2` |
| `sessd-tools` | `sessd-inspect`, `sessd-migrate` |

Arch names the lastlog2 client `sessd-lastlog2` because `util-linux` owns
`/usr/bin/lastlog2`; Alpine adds `sessd-doc`; Slackware ships a single `.txz`.

## Installed paths and modes

| Path | Mode / owner | Purpose |
| :--- | :--- | :--- |
| `/etc/sessd/sessd.conf` | `0644 root:root` | local config; edits survive upgrades |
| `/var/lib/sessd` | `0700 sessd:sessd` | history database |
| `/var/lib/sessd/spool` | `2770 root:sessd` | durable PAM spool |
| `/run/sessd` | `0755 sessd:sessd` | Varlink socket and runtime state |

RPM additionally ships an AppArmor profile.

## Service account

The daemon runs as `sessd:sessd` with no Linux capabilities and refuses to run
as root. It requires Linux >= 6.5 for `SO_PEERPIDFD`-based PID monitoring. See
[security.md](../security.md) for the privilege model.

## Ownership of example config and profile

Only the `sessd` package owns `/etc/sessd/sessd.conf.example` and the AppArmor
profile. Other packages stage those files but remove them before packaging so
the files are not installed twice. Distro-specific details (for example Debian
`dh_installsystemd` using `/lib` vs `/usr/lib`) stay on the distro page.

## PAM stacks

No package edits a PAM stack. The operator enables the module explicitly with
`session optional pam_sessd.so` in the appropriate service file. See
[pam.md](../usage/pam.md) and [pam_sessd(8)](../man/pam_sessd.8).

## Removal and upgrades

Stop the service before removing a package. Upgrades keep state: the history
database is user data. See [upgrade.md](../operations/upgrade.md) for the
backup procedure.

## aarch64

Build on an aarch64 host or in a container. A cross-build is a validation gate
only, not a native package build. See [cross-aarch64.md](cross-aarch64.md).
