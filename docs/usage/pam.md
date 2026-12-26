<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# PAM integration

The PAM package installs `pam_sessd.so`. On Debian/Ubuntu it also registers a
`pam-auth-update` profile that adds the session line automatically. On RPM,
Arch, Alpine, Void, Gentoo, and Slackware, session recording is opt-in: a wrong
edit to a shared stack can lock every account out.

The module never denies a login. It writes the event to the durable spool, calls
the daemon, and returns `PAM_SUCCESS` even when the daemon is unavailable.

## Enable session recording

On Debian/Ubuntu, `pam-auth-update --package` applies the shipped profile. On
another distribution, or for a single service, add one line to the session stack
of the service you want to record:

```pam
session optional pam_sessd.so
```

For OpenSSH use `/etc/pam.d/sshd`. For console logins the file is usually
`/etc/pam.d/login` (Debian, RPM, Void), `/etc/pam.d/system-login` (Arch,
Gentoo), or `/etc/pam.d/base-session` (Alpine).

`optional` is deliberate: a missing daemon or module error must not deny the
login. Test in a second terminal before closing the current session.

Do not put the line in a shared authentication file such as
`/etc/pam.d/system-auth`. Many services include it, recovery paths included.

### Fedora, Rocky Linux, and openSUSE

Fedora and Rocky generate `/etc/pam.d/system-auth` and `password-auth` from the
active authselect profile. Do not edit these directly:

```sh
authselect create-profile sessd -b sssd
# add the session line to /etc/authselect/custom/sessd/system-auth
# and, if used, password-auth
authselect select custom/sessd
authselect check
```

openSUSE ships `/etc/pam.d/common-session`. Add the session line there only if
every service including `common-session` should record sessions. Otherwise use
the service-specific file.

## Failed-login history for `lastb2`

The session hook records successful logins and logouts. To record password and
keyboard-interactive failures, keep the existing `pam_unix` line, change its
control field, then add the authfail instance immediately after it:

```pam
auth [success=done default=ignore] pam_unix.so try_first_pass
auth optional pam_sessd.so authfail
```

The authfail instance runs only when `pam_unix` fails. `pam_sessd` is a pure
auditor: it records the failure and always returns `PAM_IGNORE`. The `optional`
control (equivalent to `[success=ok default=ignore]`) tells PAM to ignore that
result, so the authentication outcome is decided only by `pam_unix`: a wrong
password stays a failure and a correct password stays a success.

**Do NOT use `[default=die]` for this module.** Under `[default=die]` the
`default` action covers `PAM_IGNORE`, turning the auditor's result into a hard
denial (`PAM_PERM_DENIED`) before any password prompt. See
[`pam_sessd(8)`](../man/pam_sessd.8) for the full explanation. OpenSSH does not
invoke PAM authentication for publickey; failed keys are not recorded.

## Module options

Options are space-separated name/value pairs on the PAM line:

```pam
session optional pam_sessd.so socket_path=/run/sessd/io.sessd \
    spool_dir=/var/lib/sessd/spool timeout_ms=500
```

`socket_path`, `spool_dir`, and `timeout_ms` are the available options; their
defaults and accepted ranges are listed in
[`pam_sessd(8)`](../man/pam_sessd.8). An invalid value is ignored and
the default remains in effect. The module
checks `GetInfo.api_version` and requires exactly `1` (`api_version=1`, the
protocol major version); a mismatch keeps the event in the spool instead of
sending an incompatible request.

`io.sessd.Logout` accepts exactly one identifier: the `session_id` when known,
otherwise the *login* event id from the PAM session data. The module never
sends a fresh logout UUID the daemon cannot resolve. `PAM_RUSER` is
remote-originated: it is logged for audit correlation but is not stored in the
event, so it does not become a trusted `host`/`source_ip` field.

The daemon takes the peer pidfd with `SO_PEERPIDFD` on Linux >= 6.5 and runs
with zero Linux capabilities; polling that pidfd closes the live session when
the process exits. sessd does not write wtmp, btmp, or lastlog: SQLite is the
sole authoritative runtime store, while PAM and native tools continue to write
wtmp themselves.

## Alpine Linux

BusyBox `login`, `su`, and `crond` do not call PAM. The authfail and session
hooks therefore cannot observe those services. Use a PAM-enabled `sshd` or
direct Varlink clients. Alpine has no util-linux `last`; use `last2`. See
[../limitations.md](../limitations.md).

## Verification

After the first login:

```sh
who2
last2 -n 10
```

For failed-login recording:

```sh
sudo lastb2 -n 10
```

If the daemon is down, inspect the spool and the daemon log:

```sh
ls -l /var/lib/sessd/spool
journalctl -u sessd            # systemd distributions
tail -n 50 /var/log/sessd.log  # OpenRC and runit installs
sessd-inspect --json
```

The spool survives a daemon outage and is replayed at daemon startup or before
the next PAM hook. The directory is `2770 root:sessd`; files are `0640`. Replay
is a trust boundary: only regular files written by root, or by the replaying
process's own UID in a private test spool, are dispatched. A file planted by
another unprivileged UID is rejected.

## Removal

Remove the lines you added from the service file or authselect profile. Removing
the PAM package does not remove a manually added line. The inactive
`/etc/pam.d/sessd-example` is a template and is not used unless a service named
`sessd-example` includes it.
