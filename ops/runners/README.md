<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Self-hosted runner provisioning bundle (sessd)

This bundle provisions **self-hosted GitHub Actions runners** for sessd. The
contract is
[`.github/workflows/RUNNER-REQUIREMENTS.json`](../../.github/workflows/RUNNER-REQUIREMENTS.json)
(schema version 1); background is in
[`docs/development/ci.md`](../../docs/development/ci.md).

Three self-hosted roles exist, all Linux x64, enrolled with labels
`self-hosted, linux, x64, <role>`; see
[ci.md#runner-requirements](../../docs/development/ci.md#runner-requirements)
and the `roles` object in
[RUNNER-REQUIREMENTS.json](../../.github/workflows/RUNNER-REQUIREMENTS.json).

| Role | Environment | Runs |
| :--- | :--- | :--- |
| `sessd-heavy` | `self-hosted` | sanitizers, TSan, Valgrind, coverage, fuzz-smoke, docs, 8h fuzz matrix ([fuzz-nightly.yml](../../.github/workflows/fuzz-nightly.yml), [`fuzz_targets` in RUNNER-REQUIREMENTS.json](../../.github/workflows/RUNNER-REQUIREMENTS.json)) |
| `trusted-only` | `trusted-only` | rootful / PAM-rootful integration (rootful container, no systemd PID 1) |
| `systemd-vm` | `vm` | live systemd VM, distro image matrix ([`images[]` in RUNNER-REQUIREMENTS.json](../../.github/workflows/RUNNER-REQUIREMENTS.json)), aarch64 cross/QEMU matrix |

## Prerequisites

- **Root access** on the host (`sudo bash ops/runners/bootstrap.sh`).
- A Debian/Ubuntu-like host with `apt` (the bootstrap installs `curl jq git
  ca-certificates podman`), or equivalent out-of-band package provisioning.
- `python3` (stdlib only) for `verify-contract.sh`.
- Network egress to `github.com`, `ghcr.io`, `docker.io` and apt mirrors;
  `no_proxy` exemptions (`proxy.no_proxy` in the
  [manifest](../../.github/workflows/RUNNER-REQUIREMENTS.json)) include
  `localhost,127.0.0.1,::1,ghcr.io,docker.io`.
- **Disk and housekeeping:** see
  [ci.md#disk-and-housekeeping](../../docs/development/ci.md#disk-and-housekeeping)
  and `disk_min_gb` in the manifest.
- A GitHub registration token obtained at apply time (see below). Never store
  one in this repository.

## Apply order

1. **Bootstrap (all roles):** `sudo bash ops/runners/bootstrap.sh`
   - creates the dedicated unprivileged user `git`, installs base deps,
     creates `/opt/actions-runner` and `/usr/local/bin`, applies baseline
     sysctl settings.
2. **Role-specific provisioning (out of band):** install the toolchain and
   capabilities listed under `roles.<role>.capabilities` in the JSON manifest:
   - `sessd-heavy`: Meson/Ninja/GCC/ccache, Clang + libFuzzer + ASan runtime,
     `clang-tidy`, `gcovr`, Valgrind, Doxygen, `python3`, `gh` CLI.
   - `trusted-only`: rootful container with host PID/network + `CAP_NET_ADMIN`,
     PAM stack, **without** systemd PID 1.
   - `systemd-vm`: systemd PID 1 + logind + machinectl, podman images, aarch64
     cross toolchain, `qemu-user-static`, `pahole`, and the single passwordless
     sudo wrapper at `/usr/local/bin/live-state-systemd.sh` (plus the `sudoers`
     rule from `sudoers_rules` in the manifest).
3. **Register the runner (operator, token supplied at apply time):** see next
   section and the registration notes in `bootstrap.sh`.
4. **Verify:** `bash ops/runners/verify-contract.sh <role>` - exit 0 means the
   host contract and the YAML/JSON contract agree.

## Where to get the registration token

GitHub repository/organisation -> **Settings -> Actions -> Runners -> New
self-hosted runner**. The token is short-lived (1 hour) and single-use. Export
it into the operator shell for the registration command only:

```bash
export RUNNER_TOKEN='<paste-from-GitHub-UI>'
sudo -u git bash -lc 'cd /opt/actions-runner && \
  ./config.sh --url "<repo-or-org-url>" --token "$RUNNER_TOKEN" \
    --name "<host>-<role>" \
    --labels "self-hosted,linux,x64,<role>" \
    --work "/opt/actions-runner/_work" --unattended --replace'
sudo -u git bash -lc 'cd /opt/actions-runner && \
  sudo ./svc.sh install git && sudo ./svc.sh start'
unset RUNNER_TOKEN
```

**Never** hardcode, commit or log the token.

## Security notes

- Run jobs as the dedicated unprivileged `git` user; never as `root`.
- Least privilege: no blanket sudo for `git`. On `systemd-vm` the only
  passwordless command patterns are `/usr/local/bin/live-state-systemd.sh` and
  `podman pull` pinned by argv regex to the exact 12 distro images; other roles
  have no passwordless sudo. Provision exactly the `sudoers_rules` listed in
  the manifest (see [ci.md#sudoers-wrapper](../../docs/development/ci.md#sudoers-wrapper)).
- All self-hosted workflows (`ci-slow.yml`, `distro.yml`, `fuzz-nightly.yml`)
  are manual `workflow_dispatch` only, with no `push`, `pull_request` or
  `schedule` trigger.
- Environments `self-hosted`, `trusted-only`, `vm` have **no required
  reviewers** - they only scope protected runner access (see
  [ci.md#environments](../../docs/development/ci.md#environments)). Fork-PR safety comes
  from the repeated job-level guard
  `github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main'`.
- GitHub-hosted jobs run fork PRs unprivileged with no secrets and no
  self-hosted runner access. Never expose `GH_TOKEN` to fork PRs.
- Keep `persist-credentials: false` on `actions/checkout`; redact self-hosted
  logs before upload (see
  [ci.md#redact-steps-on-self-hosted-jobs](../../docs/development/ci.md#redact-steps-on-self-hosted-jobs)).
- Host firewall: VM runners are private/NAT-only, no inbound ports; permit
  egress to registries and apt mirrors only.

## How to confirm the runner picked up its labels

1. GitHub -> **Settings -> Actions -> Runners** - the host must show as **Idle**
   with labels `self-hosted`, `linux`, `x64`, `<role>`.
2. Trigger a workflow that targets the role (e.g. `workflow_dispatch` on
   `ci-slow.yml`), then in the job log check the `runner-info.json` /
   `runner-meta.json` artifact: `labels` must equal the role's
   `labels` and `runner_environment` must equal its `environment` from the
   JSON manifest (see
   [ci.md#runner-telemetry-artifacts](../../docs/development/ci.md#runner-telemetry-artifacts)).
3. Locally, run `bash ops/runners/verify-contract.sh <role>` and inspect the
   JSON report: every `check` must have `"ok": true` (labels, environment,
   wrapper flags re-derived from the YAML, required binaries/ASan runtime,
   podman images, disk minimum). Exit 1 pinpoints the first discrepancies.

## Files

- `bootstrap.sh` - base provisioning for all self-hosted roles (root required;
  registration is manual).
- `verify-contract.sh` - stdlib Python check of contract + host; JSON output,
  exit 1 on mismatch.
