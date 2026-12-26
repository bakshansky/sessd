<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Clients

`sessd` ships four Varlink clients. They do not open the SQLite database; they
ask the daemon for the session-oriented read model.

All clients accept `--socket PATH` (default `/run/sessd/io.sessd`), `--json`,
`--help`, and `--version`. `--json` prints the response parameters, normally
mirroring the daemon response. `who2 -u` is the exception: its printed
`sessions` array is filtered to the requested user.

## `last2`

Show session history.

```sh
last2
last2 -n 20
last2 -u alice
last2 --since 2026-01-01 --until 2026-02-01
last2 --json
last2 -f /var/log/wtmp.1
```

| Option | Meaning |
| :--- | :--- |
| `-u`, `--user USER` | only sessions for `USER`. |
| `-n`, `--limit N` | at most `N` sessions; `0` prints nothing. |
| `--since WHEN` | lower bound: `YYYY-MM-DD`, `YYYY-MM-DDTHH:MM:SS`, or `@epoch`. |
| `--until WHEN` | upper bound with the same formats. |
| `-f`, `--file FILE` | read an external historical 384-byte wtmp file offline. |

The daemon path prints one line per session with login time, logout
time, and duration; an open session is marked still logged in. `-f` uses the
shared legacy reader (`sessd_wtmp_read_file()`) and is fully offline: no
daemon, no SQLite, no writes. It reads external historical files written by PAM
or native tools, pairs logins and logouts by `(user, tty, pid)`, and works on
rotated files. sessd itself never writes wtmp. See [last2(1)](../man/last2.1)
for the limit default and clamp.

## `who2`

Show currently active sessions.

```sh
who2
who2 -u alice
who2 --json
```

`Who` merges PAM sessions with systemd-logind sessions. A logind row matching a
PAM row by `(user, tty, leader pid)` is suppressed, so a session is not printed
twice. PAM rows carry a UUIDv7 `session_id`; logind-only rows have
`source = "logind"` and no persisted history.

Container sessions are printed as `user (container:<id>)`; JSON exposes the raw
`container` value. Use `who2 --json` when the exact ID matters. With `-u`, the
`--json` output is also filtered: it prints an object whose `sessions` array
contains only the requested user's rows, not the unfiltered daemon response.
See [who2(1)](../man/who2.1) for the JSON shape.

## `lastlog2`

Show the most recent login for users.

```sh
lastlog2
lastlog2 -u alice
lastlog2 --json
```

The daemon returns only users present in the `lastlog` table; the client prints
`Never logged in` for a user without a row. On Arch Linux the binary is
installed as `sessd-lastlog2`, because util-linux already owns
`/usr/bin/lastlog2`. See [lastlog2(1)](../man/lastlog2.1).

## `lastb2`

Show failed-login history. The `Lastb` method is root-only, matching classic
`lastb` and the `btmp` permission model. Non-root callers get PermissionDenied.

```sh
sudo lastb2
sudo lastb2 -u alice
sudo lastb2 --since 2026-01-01
sudo lastb2 -f /var/log/btmp.1
```

The text view prints a `USER TTY FROM FAILED@ END` header. `FAILED@` is the
failure time; `END` always shows `-` because a failure has no duration.

Failures come from two producers:

- live PAM authfail observations recorded by `pam_sessd.so authfail`;
- imported btmp records from `sessd-migrate`.

With `-f`, `lastb2` reads an external historical btmp file offline without a
daemon; the default path queries the root-only `Lastb` Varlink method. The `Lastb`
method checks `SO_PEERCRED`. sessd never writes btmp; new failures come only from
the authfail hook and imported historical files.

OpenSSH publickey failures are not recorded because OpenSSH does not invoke PAM
authentication for publickey. See [../limitations.md](../limitations.md).

An old daemon that does not implement `Lastb` reports a version-skew error; in
`--json` mode it emits a `NotImplemented` error object.

## JSON output

`--json` returns the response parameters, for example:

```json
{
  "sessions": [
    {
      "session_id": "01900000-0000-7000-8000-000000000001",
      "event_id": "01900000-0000-7000-8000-000000000002",
      "user": "alice",
      "tty": "pts/0",
      "host": "192.0.2.10",
      "service": "sshd",
      "container": "",
      "source": "pam",
      "login_us": 1767225600000000,
      "idle_us": 0,
      "idle_known": false,
      "logout_us": 0,
      "logout_known": false,
      "still_logged_in": true,
      "status": "confirmed"
    }
  ]
}
```

Timestamps are microseconds since the Unix epoch; an empty string means absent.
`logout_us` is always an integer (0 when unknown), never JSON null;
`logout_known` distinguishes an open session (`logout_us` is 0) from a closed
one (`logout_us` is a timestamp). `Who` rows also carry `idle_us` and
`idle_known`; a logind-only row has `source = "logind"` and `status = "active"`.
Do not parse the text output in scripts; use `--json`.

## Exit status and errors

A client exits `0` on success and non-zero on a transport, permission, or
protocol error. A missing daemon is reported on stderr; see
[../operations/troubleshooting.md](../operations/troubleshooting.md) for the
service checks. PAM keeps recording events while the daemon is down, so a
temporary client failure does not lose a login.
