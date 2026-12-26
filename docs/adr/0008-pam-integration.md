<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# 0008. PAM integration

## Context

PAM is the only component whose failure can lock users out. The module must not
deny a session, must not hang the login path, and must survive a daemon outage
without losing events.

`open_session` is the confirmation point. A two-phase `Login`/`Confirm` path
leaves a logged-in user behind the 60-second PENDING timeout when the reply is
lost. The module also needs a durable fallback while the daemon is down and
must tolerate module/daemon version skew.

## Decision

Implement `pam_sm_open_session`, `pam_sm_close_session`, and an `authfail`-only
`pam_sm_authenticate`. Do not implement credential or password changes.

- PAM uses `io.sessd.LoginConfirmed`, not `Login` + `Confirm`.
  `LoginConfirmed` inserts CONFIRMED in one operation and is idempotent by
  `event_id`, so a retried call after an ambiguous timeout cannot double-insert
  a session.
- Live calls let the daemon identify the peer from `SO_PEERCRED` and the
  `SO_PEERPIDFD` descriptor obtained at `accept(2)`; the PID comes from the
  kernel, never from request data. Replayed calls have no live peer and store
  `pid=0`.
- Every event is written to `/var/lib/sessd/spool/<event_id>.json` before the
  Varlink call, so a daemon that is down still gets the event replayed later.
  The directory is `2770 root:sessd` and files are `0640`, because the PAM
  module runs as root while the daemon runs as `sessd` and both need access.
- Spool creation uses a unique temp file, `fsync`, and an atomic `link(2)`.
  `link(2)` is create-if-absent, so a duplicate cannot replace an existing
  event. The `.state` sidecar uses temp + `rename` so readers never see a
  partial record.
- Replay removes an event only after success or a permanent error. Transport
  errors, `DatabaseUnavailable`, and protocol-version skew keep it, because
  the daemon could still accept the event after a restart or upgrade.
- `classify_response()` treats only `InvalidArgument` and `PermissionDenied` as
  permanent. `InvalidArgument` is not downgraded to a transient error, because
  retrying a malformed request forever just grows the spool. A missing
  response object is kept rather than counted as success.
- `sessd_spool_cleanup()` removes an event older than 24 hours once a replay
  attempt is recorded, or older than 7 days when the last attempt found the
  daemon down. The age comes from the UUIDv7 timestamp in `event_id`.
  Unattempted events are kept. Corrupt files are logged and removed. A
  timestamp ahead of the local clock after a wall-clock step is not corrupt:
  replay skips dispatch and both replay and cleanup keep the event until the
  clock catches up.
- PAM checks `GetInfo.api_version` and requires exactly the version it was built
  against (currently 1). A near-match can change field meanings silently, so a
  mismatch is treated as a protocol error. A mismatch spools the event and
  returns success, since a version skew must not deny a login.
- `Logout` requires exactly one of `session_id` or `event_id`. The module sends
  `session_id` when known, otherwise the login event id from PAM session data;
  it does not invent a fresh logout UUID. The old `user`/`tty`/`service`
  attribute fallback is removed because two sessions on one tty are ambiguous.
- The module never logs passwords, PAM responses, or tokens; journald has a
  wider readership. It uses a 500 ms default deadline and opens a fresh Varlink
  connection per call, so a wedged connection cannot stall the next login.
- Installation does not edit a shared PAM stack. PAM recording is opt-in except
  for Debian/Ubuntu, where the package registers a `pam-auth-update` profile.
  RPM, Arch, Alpine, Void, Gentoo, and Slackware require the administrator to
  add the session line to the chosen service.

`api_version = 1` is the first protocol version; there is no earlier protocol
to remain compatible with.

## Consequences

PAM has an atomic login path and a durable fallback. The spool can be replayed
by both PAM and the daemon. Unique names and idempotent daemon operations make
concurrent replay safe; neither side needs a lock that could survive a crash.

The worst case is a blocked `fsync` on a hung local disk. Socket I/O is bounded.
Local filesystem calls cannot be timed out from a PAM module; this is the same
exposure as syslog/journald. On Alpine, BusyBox services do not call PAM, so the
module never sees those logins. Use a PAM-enabled service or a direct Varlink
client.
