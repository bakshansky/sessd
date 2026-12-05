<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Service management

`sessd` runs as the unprivileged `sessd` account with exactly
`CAP_NET_ADMIN` and `CAP_SYS_PTRACE`. It refuses to start as UID 0. The service
manager or init script drops to the account and grants those capabilities.

The two capabilities serve the PID monitor and are **not** a security
boundary: `CAP_SYS_PTRACE` can inspect other processes and `CAP_NET_ADMIN` is
broad. Confinement comes from the systemd sandbox and the AppArmor profile,
not from the capability set. On SELinux systems the shipped policy is an
example; no package installs or enforces it; see `contrib/selinux/README.md`.

The default paths are:

| Path | Mode / owner | Purpose |
| :--- | :--- | :--- |
| `/etc/sessd/sessd.conf` | `0644 root:root` | configuration |
| `/var/lib/sessd` | `0700 sessd:sessd` | state directory |
| `/var/lib/sessd/history.db` | `0600 sessd:sessd` | SQLite history |
| `/var/lib/sessd/spool` | `2770 root:sessd` | PAM fallback spool |
| `/run/sessd` | `0755 sessd:sessd` | runtime directory |
| `/run/sessd/io.sessd` | `0666` | Varlink socket |

## systemd

The unit is installed as `sessd.service`:

```sh
sudo systemctl enable --now sessd
sudo systemctl status sessd
sudo systemctl reload sessd     # SIGHUP; see configuration.md
sudo systemctl restart sessd
journalctl -u sessd -f
```

The unit sets `User=sessd`, `Group=sessd`,
`AmbientCapabilities=CAP_NET_ADMIN CAP_SYS_PTRACE`, and a restricted
`CapabilityBoundingSet`. It also enables `StateDirectory=sessd`,
`RuntimeDirectory=sessd`, and a sandbox described in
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
ambient capabilities:

```text
command_user="sessd:sessd"
supervise_daemon_args="--capabilities ^cap_net_admin,^cap_sys_ptrace"
```

`--chuid` is not an OpenRC option, and the `^` prefix makes the capabilities
ambient so they survive the setuid transition. `start_pre` create and fix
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
    --inh-caps=+net_admin,+sys_ptrace \
    --ambient-caps=+net_admin,+sys_ptrace \
    --no-new-privs \
    /usr/sbin/sessd --foreground --config /etc/sessd/sessd.conf
```

`--bounding-set=-all` clears the bounding set, `--no-new-privs` sets the
no-new-privs flag, and the inheritable/ambient sets carry the two capabilities
across the setuid transition; together these stop the daemon regaining
privileges through a setuid helper. `/etc/sv/sessd/conf` can override `OPTS`.

## Slackware

The native package installs `/etc/rc.d/rc.sessd`:

```sh
sudo /etc/rc.d/rc.sessd start
sudo /etc/rc.d/rc.sessd status
sudo /etc/rc.d/rc.sessd restart
sudo /etc/rc.d/rc.sessd stop
```

Add `/etc/rc.d/rc.sessd start` to `/etc/rc.d/rc.local` for boot. The script
applies the state and spool modes, then uses `setpriv` with the same two
capabilities. It stores the PID in `/var/run/sessd.pid` and waits until
`/run/sessd/io.sessd` appears.

## Manual foreground start

For a controlled test, start the daemon from a root shell after dropping
privileges and granting capabilities:

```sh
sudo capsh --user=sessd \
    --caps=cap_net_admin,cap_sys_ptrace+eip \
    --addamb=cap_net_admin,cap_sys_ptrace --no-new-privs -- \
    -c '/usr/sbin/sessd --foreground --config /etc/sessd/sessd.conf'
```

`+ep` grants effective/permitted capabilities, but they are lost when `capsh`
changes the user. `+eip` plus `--addamb` adds them to the ambient set, so the
caps survive the setuid transition. `--no-new-privs` mirrors the systemd unit.

Alternatively use `setpriv` with an explicit bounding set and no-new-privs, as
in the runit script:

```sh
sudo setpriv --reuid=sessd --regid=sessd --clear-groups \
    --bounding-set=-all \
    --inh-caps=+net_admin,+sys_ptrace \
    --ambient-caps=+net_admin,+sys_ptrace \
    --no-new-privs \
    /usr/sbin/sessd --foreground --config /etc/sessd/sessd.conf
```

Do not run the binary as root: it exits with an error by design.

## Reload and shutdown

`SIGHUP` reloads `log_level`, `prune_after_days`, and shadow settings. See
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
