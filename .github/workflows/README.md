<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# GitHub workflows

This directory holds the GitHub Actions workflows. The self-hosted jobs live
in `ci-slow.yml`; the package and architecture matrix lives in `distro.yml`.
See [CI](../../docs/development/ci.md) for the full pipeline description.

Every file here starts with the SPDX header above, uses the literal `"on"` key
(so YAML 1.1 linters do not coerce it to `true`), and declares
`permissions: contents: read` unless a job needs more.

## Adding a test

Register the test in Meson and add an anti-SKIP gate where it is mandatory;
the authoring steps are in [CI - Adding a test](../../docs/development/ci.md#adding-a-test).
For workflow placement:

- fast, GitHub-hosted gates and build/test -> `ci.yml`;
- rootless sanitizers, Valgrind, coverage, fuzz smoke -> `ci-slow.yml`;
- rootful/PAM/VM/package/cross builds -> `ci-slow.yml` (`trusted-only`,
  `systemd-vm`) or `distro.yml`;
- documentation -> `docs.yml`; 8h fuzzing -> `fuzz-nightly.yml`.

All self-hosted workflows (`ci-slow.yml`, `distro.yml`, `fuzz-nightly.yml`)
are manual `workflow_dispatch` only; do not add `push` or `schedule` triggers
to them. Every privileged job pins `github.event_name == 'workflow_dispatch'`
and `github.ref == 'refs/heads/main'` as defense in depth.

## Adding a gate

- Put a fast, locally reproducible gate in `tools/dev/check.sh` (the `--quick`
  path runs the default gates) and call it from `ci.yml`; keep the explicit
  invocation list so the gate is visible in the workflow file.
- Capture all gate output into a log even when an early gate fails, print it,
  and upload it with `if: failure()` using the pinned `upload-artifact` action.
- Use `set -eo pipefail` (or `shell: bash`) so a failure cannot be hidden by a
  pipe such as `tee`. Remember that `grep -c` exits 1 on zero matches and needs
  `|| true` before an assertion.
- Add a single required `summary` job with `needs: [...]` and
  `if: ${{ !cancelled() }}` for branch protection; a missing/skipped required
  job must fail the aggregate check. Use bracket notation (`needs['build-test']`)
  for job ids containing a hyphen. Set a `timeout-minutes` on every job as a
  time limit.

## Trusted-ref guard rules

Required on **every** job that runs repository-controlled code on a self-hosted
runner or under sudo/passwordless-sudo wrappers:

- [ ] Keep the workflow on `workflow_dispatch` only (no `push`, `pull_request`
      or `schedule`) and add the dispatch-on-main guard to **every** job
      (including every job in a `needs` chain); the exact expression and
      rationale are in [CI - Environments](../../docs/development/ci.md#environments).
- [ ] Set the matching `environment:` (`self-hosted`, `vm`, or `trusted-only`)
      so the protected runner is gated by environment rules.
- [ ] `actions/checkout` with `persist-credentials: false`.
- [ ] GitHub-hosted jobs used for fork PRs run unprivileged: no secrets, no
      passwordless sudo over repository-controlled shell.
- [ ] Never commit credentials, internal addresses, or SSH aliases; the VM is
      private and NAT-only.

## SHA-pin rule

Every `uses:` action is pinned to a full 40-character commit SHA followed by a
`# vN` comment (e.g. `actions/checkout@11d5960a... # v4`). Do not use floating tags
like `@v4` or `@main`. Reuse the SHAs already present in these workflows for
`checkout`, `setup-python`, `cache`, `upload-artifact`, and `download-artifact`.
The only exception is the local shell builtins and in-repo scripts.

## Environment rule

- Self-hosted heavy jobs declare `environment: self-hosted`; VM jobs declare
  `environment: vm`; rootful trusted jobs declare `environment: trusted-only`;
  the `publish` job in `release.yml` declares `environment: release`.
- Keep `permissions` least-privilege; the workflow-specific exceptions are in
  [CI - Lanes](../../docs/development/ci.md#lanes).
- Do not request `id-token: write` (OIDC) unless a job actually talks to an
  OIDC-protected registry.

## Concurrency by pool

Set a top-level `concurrency:` group per runner pool and choose cancellation to
match the pool:

| Pool | Group | `cancel-in-progress` |
| :--- | :--- | :--- |
| fast, GitHub-hosted (`ci.yml`) | `fast-${{ github.ref }}` | `true` |
| docs (`docs.yml`) | `docs-${{ github.ref }}` | `true` |
| release (`release.yml`) | `release-${{ github.ref }}` | `false` |
| 8h fuzz (`fuzz-nightly.yml`) | `fuzz` | `false` |
| single-capacity systemd VM (`ci-slow.yml`, `distro.yml`) | `sessd-vm` | `false` |

VM-backed workflows **must** share the exact group `sessd-vm` so they cannot
overlap on the single runner. In `distro.yml` the jobs that share `/etc/pam.d/su`,
`sessdtest`, and the sudo wrapper form a linear `needs` chain (see
[ci.md](../../docs/development/ci.md#runner-requirements)). The performance job
is a separate `ci-slow.yml` job on the `trusted-only` runner with no `needs`;
it is isolated from competing builds by that dedicated runner.

## Where to find logs

- **Actions UI:** open the workflow run -> job -> step for live and completed
  logs; download the full run log from the run page.
- **Uploaded artifacts:** see the artifact inventory in
  [ci.md#json-artifacts](../../docs/development/ci.md#json-artifacts).
- **Meson details:** `build/meson-logs/testlog.txt`, `testlog.json`, and
  `meson-log.txt`, uploaded on failure by the build/test jobs.
- **Self-hosted VM status:** each VM job runs a `Runner status` step (see
  [ci.md#sudoers-wrapper](../../docs/development/ci.md#sudoers-wrapper)); fuzz
  jobs print final libFuzzer stats and quarantine known crash/oom/timeout/leak
  inputs.
- **CLI:** `gh run list` and `gh run view <id> --log` (with `GH_TOKEN` from the
  job env where the workflow downloads its own artifacts).
