<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Service management

`sessd` runs as the unprivileged `sessd` account with **zero Linux
capabilities**. All five capability sets (`CapInh`, `CapPrm`, `CapEff`,
`CapBnd`, `CapAmb`) are empty and `NoNewPrivs` is set. It refuses to start as
UID 0. The service manager or init script drops to the account and clears all
capabilities.

Live sessions are closed by polling the peer pidfd obtained with `SO_PEERPIDFD`
at `accept(2)`; Linux >= 6.5 is required. No netlink subscription,
`/proc/<pid>/stat` inspection, or privileged process monitoring is needed.
Confinement comes from the systemd sandbox and the AppArmor profile, not from
capabilities. The SELinux policy is an example that no package installs or
enforces; see [SELinux policy is an example](../limitations.md#selinux-policy-is-an-example).

The default paths and their modes come from the shared packaging conventions;
see [Installed paths and modes](../packaging/conventions.md#installed-paths-and-modes).

## systemd

The unit is installed as `sessd.service`:

```sh
sudo systemctl enable --now sessd
sudo systemctl status sessd
sudo systemctl reload sessd     # SIGHUP; see configuration.md
sudo systemctl restart sessd
journalctl -u sessd -f
```

The unit sets `User=sessd`, `Group=sessd`, an empty
`CapabilityBoundingSet=`, and `NoNewPrivileges=yes`. It also enables
`StateDirectory=sessd`, `RuntimeDirectory=sessd`, and a sandbox described in
[../security.md](../security.md).

On Arch Linux the client binary is `sessd-lastlog2`, not `lastlog2`, because
util-linux already owns `/usr/bin/lastlog2`. The daemon service is the same
systemd unit.

## OpenRC

Alpine and Gentoo install `/etc/init.d/sessd`:

```sh
sudo rc-update add sessd default
sudo rc-service sessd start
sudo rc-service sessd status
sudo rc-service sessd restart
```

The script uses `supervise-daemon` with `command_user="sessd:sessd"` and
`setpriv --bounding-set=-all --no-new-privs` to drop all capabilities and set
the no-new-privs flag:

```text
command_user="sessd:sessd"
command_args="... setpriv --bounding-set=-all --no-new-privs ..."
```

`--chuid` is not an OpenRC option. `start_pre` creates and fixes
`/var/lib/sessd` (`0700 sessd:sessd`) and `/var/lib/sessd/spool`
(`2770 root:sessd`). `output_logger="logger -t sessd -p daemon.info"` and
`error_logger="logger -t sessd -p daemon.err"` send stdout and stderr to syslog;
the daemon account cannot create a root-owned `/var/log/sessd.log`.

## runit

Void installs `/etc/sv/sessd` and enables it with a service symlink:

```sh
sudo ln -s /etc/sv/sessd /var/service/sessd
sudo sv status sessd
sudo sv start sessd
sudo sv restart sessd
```

The run script creates `/var/lib/sessd` (`0700`), `/var/lib/sessd/spool`
(`2770`), and `/run/sessd` (`0755`), then starts:

```sh
setpriv --reuid=sessd --regid=sessd --clear-groups \
    --bounding-set=-all \
    --no-new-privs \
    /usr/sbin/sessd --foreground --config /etc/sessd/sessd.conf
```

`--bounding-set=-all` clears the bounding set and `--no-new-privs` sets the
no-new-privs flag, so the daemon cannot regain privileges through a setuid
helper. `/etc/sv/sessd/conf` can override `OPTS`.

## Slackware

The native package installs `/etc/rc.d/rc.sessd`:

```sh
sudo /etc/rc.d/rc.sessd start
sudo /etc/rc.d/rc.sessd status
sudo /etc/rc.d/rc.sessd restart
sudo /etc/rc.d/rc.sessd stop
```

Add `/etc/rc.d/rc.sessd start` to `/etc/rc.d/rc.local` for boot. The script
applies the state and spool modes, then uses `setpriv --bounding-set=-all
--no-new-privs` with no capabilities. It stores the PID in `/var/run/sessd.pid`
and waits until `/run/sessd/io.sessd` appears.

## Manual foreground start

For a controlled test, start the daemon from a root shell after dropping
privileges and clearing all capabilities:

```sh
sudo setpriv --reuid=sessd --regid=sessd --clear-groups \
    --bounding-set=-all \
    --no-new-privs \
    /usr/sbin/sessd --foreground --config /etc/sessd/sessd.conf
```

`--bounding-set=-all` gives an empty bounding set and `--no-new-privs` sets the
no-new-privs flag. Do not use `capsh` to grant capabilities: the daemon fails
closed if any capability is present. Do not run the binary as root: it exits
with an error by design.

## Reload and shutdown

`SIGHUP` reloads `log_level` and `prune_after_days` only. See
[../usage/configuration.md](../usage/configuration.md). `SIGTERM` and `SIGINT`
request a clean shutdown; the daemon drains the Varlink server, writes the
clean-shutdown marker, then exits. `SIGPIPE` is ignored.

## Verification

```sh
systemctl is-active sessd          # or rc-service/sv/rc.sessd status
ss -xl | grep /run/sessd/io.sessd
who2
last2 -n 5
sessd-inspect --stats
```

If the service starts but clients cannot connect, check the socket path in
`/etc/sessd/sessd.conf` and the peer credentials policy in
[../security.md](../security.md).
