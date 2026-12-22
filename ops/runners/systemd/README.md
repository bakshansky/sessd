<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# actions-runner systemd units

This directory holds the systemd **template** unit for the GitHub Actions
self-hosted runners described in
[`.github/workflows/RUNNER-REQUIREMENTS.json`](../../../.github/workflows/RUNNER-REQUIREMENTS.json).
It is deliberately a template: the instance name is the **service user**, so the
same unit serves the unprivileged and rootful roles.

## Prerequisites

Register the runner first as described in
[`ops/runners/README.md`](../README.md). This unit is a template: the instance
name is the service user (`git` for `sessd-heavy`/`systemd-vm`, `root` for
`trusted-only`). The runner is installed to `/opt/actions-runner` (override with
`RUNNER_DIR`).

## Install / enable the unit

Copy the template into place, then enable the correct instance:

```sh
sudo install -m 0644 ops/runners/systemd/actions-runner@.service \
  /etc/systemd/system/actions-runner@.service
sudo systemctl daemon-reload

# sessd-heavy / systemd-vm (unprivileged listener)
sudo systemctl enable --now actions-runner@git.service

# trusted-only (rootful container, uid 0 + CAP_NET_ADMIN)
sudo systemctl enable --now actions-runner@root.service
```

Alternatively, `runner-service.sh install [ROLE]` runs GitHub's own `svc.sh
install <user> && svc.sh start`, which creates the equivalent
`actions.runner.<org>.<name>.service` unit (the manifest records this as the
canonical `svc.sh` registration path). Pick **one** of the two mechanisms per
host; do not run both.

Unit behaviour:

- `After=network-online.target` / `Wants=network-online.target` - the runner
  needs egress to GitHub (and to ghcr.io/docker.io for VM image pulls).
- `User=%i` - the instance name; `WorkingDirectory=/opt/actions-runner`;
  `ExecStart=/opt/actions-runner/run.sh`.
- `Restart=always`, `RestartSec=5`, `TimeoutStartSec=0` - auto-reconnect with no
  start timeout (the listener stays up across job disconnects).
- `NoNewPrivileges`: the shipped default is `yes` (safe for `sessd-heavy`).
  This is a template, so privileged roles override it via a drop-in (below).

### Drop-in for privileged roles

`trusted-only` runs as root with host PID/network and `CAP_NET_ADMIN`;
`systemd-vm` uses a narrow passwordless-sudo wrapper. Both need
`NoNewPrivileges=no` so root/sudo and setuid helpers keep working:

```sh
sudo systemctl edit actions-runner@root.service   # or @git.service for systemd-vm
# add:
#   [Service]
#   NoNewPrivileges=no
sudo systemctl daemon-reload
sudo systemctl restart actions-runner@root.service
```

`sessd-heavy` needs no drop-in. Keep the override as narrow as possible - never
weaken `sudoers` beyond the single wrapper recorded in the manifest.

## Status and logs

```sh
# template-based service
systemctl status actions-runner@git.service --no-pager -l | tail -50
systemctl is-active actions-runner@git.service

# svc.sh-based service (runner-service.sh status prints both forms)
sudo bash ops/runners/runner-service.sh status
journalctl -u actions-runner@git.service -f                 # live
journalctl -u actions.runner.*.service --since '1 hour ago'  # svc.sh units
```

A runner that is registered but never picks up jobs: check the labels in the
GitHub UI match the role, confirm the token was minted for `GH_REPO`, and check
that the listener process runs as the expected user (`systemctl show -p User
actions-runner@git.service`).

## Environment and labels

- **Labels** are set at registration time by `runner-service.sh register ROLE
  LABELS` via `config.sh --labels`; they are stored in `/opt/actions-runner/
  .runner` and are **not** changed by this unit. To change labels, re-register
  with `--replace` (the helper does this for you) and restart the service.
- **Environment variables** used by jobs (for example `GH_TOKEN` for corpus
  restore, `UBSAN_OPTIONS`, `LSAN_OPTIONS`) are declared in the workflow job's
  `env:`, not here. Do not bake secrets into the unit or `/etc/environment`.
- If a runner needs a proxy, set `http_proxy`/`https_proxy`/`no_proxy` in a
  systemd drop-in with `Environment=`, then `daemon-reload` + `restart`. The
  `no_proxy` exemptions are listed under `proxy.no_proxy` in
  [`RUNNER-REQUIREMENTS.json`](../../../.github/workflows/RUNNER-REQUIREMENTS.json)
  and in the [prerequisites](../README.md).
- The `environment:` values in the manifest gate protected runner access in
  GitHub UI; they are not the same thing as the systemd `User=`. See
  [ci.md#environments](../../../docs/development/ci.md#environments).
