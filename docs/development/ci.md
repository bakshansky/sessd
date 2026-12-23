<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# GitHub Actions CI

This page describes the GitHub Actions pipeline under `.github/workflows/`.
Privileged checks run on self-hosted runners; see
[Runner requirements](#runner-requirements) and [Coverage notes](#coverage-notes)
for the role split and runner setup.

The workflows under [`.github/workflows/`](../../.github/workflows/) are:

| Workflow | Purpose |
| :--- | :--- |
| `ci.yml` - **CI - fast** | GitHub-hosted gates, a two-runner build/test matrix, the mandatory-PAM documentation/stack gate, and the single required summary check |
| `ci-slow.yml` - **CI - slow (self-hosted)** | manual deep checks on self-hosted runners: audit backend, sanitizers, Valgrind, coverage, fuzz smoke, Doxygen, rootful/PAM integration, live systemd |
| `distro.yml` - **Distro & package matrix** | manual package install/remove and musl build/test jobs on the distro families and host targets enumerated in the [`distro-manifest.json`](../../.github/workflows/distro.yml) written by `matrix-manifest`, plus a JSON manifest and image pre-pull stage |
| `fuzz-nightly.yml` - **Fuzz (self-hosted)** | manual 8-hour libFuzzer run with a persistent, quarantine-aware corpus; the target list and per-target `max_len` come from the `fuzz-nightly.yml` matrix and `fuzz-targets.json` (see [Fuzzing](#fuzzing)) |
| `docs.yml` - **Docs** | pull-request Doxygen build and public-header audit on a GitHub-hosted runner |
| `release.yml` - **Release** | reproducible source tarball, self-containment verification, optional detached GPG signature (when `secrets.RELEASE_GPG_KEY` is configured), and `gh release create` on `v*` tags |

Only `ci.yml` and `docs.yml` run for fork pull requests. Every workflow that can
execute repository-controlled code on a self-hosted runner (`ci-slow.yml`,
`distro.yml`, `fuzz-nightly.yml`) has **only** a `workflow_dispatch` trigger:
no `push`, no `schedule`, no `pull_request`. Every privileged job carries a
job-level `github.event_name == 'workflow_dispatch' && github.ref ==
'refs/heads/main'` guard as defense in depth. There are no cron triggers and
no automatic self-hosted runs; an admin dispatches each run manually.

## Lanes

| Lane / workflow | Trigger | Runner | Jobs | Environment | Concurrency |
| :--- | :--- | :--- | :--- | :--- | :--- |
| [`ci.yml`](../../.github/workflows/ci.yml) (fast) | `push` `**` + `v*` tags, `pull_request`, `workflow_dispatch` | `ubuntu-latest`; `ubuntu-24.04`, `ubuntu-22.04` | `gates`, `build-test` (2x matrix), `pam-docs-gate`, `summary` | none | `fast-${{ github.ref }}`, cancel in progress |
| [`ci-slow.yml`](../../.github/workflows/ci-slow.yml) | `workflow_dispatch` only (manual, no push/schedule) | `[self-hosted, linux, x64, sessd-heavy]` x7, `[self-hosted, linux, x64, trusted-only]` x4, `[self-hosted, linux, x64, systemd-vm]` x3 | `audit-enabled`, `sanitizers`, `tsan`, `valgrind`, `coverage`, `fuzz-smoke`, `docs`, `rootful`, `pam-rootful`, `performance`, `live-systemd-vm`, `sandbox-mac`, `pam-latency`, `containerized-sessd` | `self-hosted` (7 heavy jobs), `trusted-only` (`rootful`, `pam-rootful`, `performance`, `pam-latency`), `vm` (`live-systemd-vm`, `sandbox-mac`, `containerized-sessd`) | `sessd-vm`, **no cancellation** |
| [`distro.yml`](../../.github/workflows/distro.yml) | `workflow_dispatch` only (manual, no push/schedule) | `ubuntu-latest` x1 (`matrix-manifest`); `[self-hosted, linux, x64, systemd-vm]` x13 | `matrix-manifest`, `pre-pull-images`, `package-deb`, `package-rpm`, `package-arch`, `package-alpine`, `package-void`, `package-gentoo`, `package-slackware-build`, `package-slackware-install`, `aarch64-cross`, `aarch64-abi`, `aarch64-qemu`, `musl-build-test` | `vm` (all 13 VM jobs); `matrix-manifest` has none | `sessd-vm`, **no cancellation** (shared with `ci-slow.yml`) |
| [`fuzz-nightly.yml`](../../.github/workflows/fuzz-nightly.yml) | `workflow_dispatch` only (manual, no push/schedule) | `[self-hosted, linux, x64, sessd-heavy]` matrix (`max-parallel: 2`); target list from the `matrix.target` / `include` entries | `fuzz` (targets from the matrix and `fuzz-targets.json`) | `self-hosted` | `fuzz`, no cancellation |
| [`docs.yml`](../../.github/workflows/docs.yml) | `pull_request`, `push` `main`, `workflow_dispatch` | `ubuntu-latest` | `docs` | none | `docs-${{ github.ref }}`, cancel in progress |
| [`release.yml`](../../.github/workflows/release.yml) | `push` `v*` tags, `workflow_dispatch` | `ubuntu-latest` | `tarball`, `verify-tarball`, `publish` | `release` (`publish` only; `tarball`/`verify-tarball` have none) | `release-${{ github.ref }}`, no cancellation |

Job names and runner labels above are transcribed from the `jobs:` blocks of
the linked YAML files. Derive the authoritative job list with
`grep -nE '^  [a-zA-Z0-9_-]+:$' .github/workflows/<file>.yml` and cross-check
roles/environments in
[`RUNNER-REQUIREMENTS.json`](../../.github/workflows/RUNNER-REQUIREMENTS.json).

Notes on the table:

- `ci.yml` deliberately does not duplicate the self-hosted VM/package matrix;
  that work lives in `ci-slow.yml` and `distro.yml`.
- `ci-slow.yml` and `distro.yml` share the `sessd-vm` concurrency group because
  one single-capacity VM backs both. A manual slow run must not be cancelled by
  a later dispatch, and rootful/trusted jobs must not overlap with it.
- `distro.yml` uses a linear `needs` chain so the package builds never compete
  for the VM: `pre-pull-images -> deb -> rpm -> arch -> alpine -> void -> gentoo ->
  slackware-build -> slackware-install -> aarch64-cross -> aarch64-abi ->
  aarch64-qemu`. The `musl-build-test` job branches off `pre-pull-images`.
  The GitHub-hosted `matrix-manifest` job writes the authoritative
  `distro-manifest.json`, whose entries are the images and host targets listed
  in the [manifest](../../.github/workflows/distro.yml); `pre-pull-images` pulls
  the container images into root's store. The exact entry count is read from
  that JSON, not restated here.
- `fuzz-nightly.yml` requests `actions: read` in addition to `contents: read`
  so `gh run list` / `gh run download` can restore the previous corpus.
  `release.yml` alone requests `contents: write` for `gh release create`; it
  deliberately does not request OIDC (`id-token: write`).
- `ci-slow.yml`, `distro.yml` and `release.yml` set `defaults.run.shell: bash`
  workflow-wide (and the `fuzz` job in `fuzz-nightly.yml` sets it at job level),
  so pipefail and other bash constructs apply to every `run` step. The other
  workflows set `shell: bash` on the individual steps that need it.

## Runner requirements

Three self-hosted roles are used. All are Linux x64 and enrolled with labels
`self-hosted, linux, x64, <role>`.

| Role | Shape / capabilities | Work it runs |
| :--- | :--- | :--- |
| `sessd-heavy` | Unprivileged self-hosted host with the full build toolchain (Meson, Ninja, GCC, Clang, `clang-tidy`, `gcovr`, Valgrind, Doxygen). The fuzz-smoke job additionally requires Clang + libFuzzer + the ASan runtime preinstalled in the image. The 8h fuzz job may install Clang only if root or passwordless `sudo -n` is available. | `audit-enabled`, `sanitizers`, `tsan`, `valgrind`, `coverage`, `fuzz-smoke`, `docs` (slow), and the `fuzz-nightly` targets from the matrix |
| `trusted-only` | Rootful container with host PID/network and `CAP_NET_ADMIN`, **without** systemd PID 1. Emits `needs_root=true`, `needs_systemd=false`, `sudoers_wrapper=""` in `runner-meta.json`. | `rootful`, `pam-rootful`, `performance` and `pam-latency` |
| `systemd-vm` | Private, single-capacity systemd VM with PID 1, logind, machinectl, podman images, aarch64 cross toolchain and narrow passwordless-sudo rules (wrapper plus exact 12-image `podman pull`): Emits `needs_root=true`, `needs_systemd=true`, `sudoers_wrapper=/usr/local/bin/live-state-systemd.sh` in `runner-meta.json`. Serialized through the shared `sessd-vm` concurrency group. | `live-systemd-vm`, `sandbox-mac`, `containerized-sessd`, `pre-pull-images`, and the whole `distro.yml` package/aarch64/musl matrix |

The authoritative JSON form of this table is
[`RUNNER-REQUIREMENTS.json`](../../.github/workflows/RUNNER-REQUIREMENTS.json)
(schema version 2): it enumerates every role's labels, environment, jobs,
capabilities, `disk_min_gb`, `concurrency_group` and `sudoers_wrappers`, plus the
images, fuzz targets with their `max_len`/corpus paths, the environments and the
single required check. It also records that the `docs` job id exists in both
`ci-slow.yml` (sessd-heavy) and `docs.yml` (GitHub-hosted) as two distinct jobs.
Keep this page and that manifest in sync.

`systemd-privileges` is authoritative only on the `systemd-vm` role. On
`trusted-only` it always exits 77, so the rootful anti-SKIP gate intentionally
does not require it; the VM job verifies that unit instead.

### apt packages

The GitHub-hosted jobs install their own dependencies:

- `ci.yml` gates: `clang-format`, `doxygen`.
- `ci.yml` build/test: `meson ninja-build ccache clang clang-tidy
  libsqlite3-dev libjansson-dev libaudit-dev libpam0g-dev libsystemd-dev python3`.
- `ci.yml` PAM gate: `meson ninja-build libpam-dev libsqlite3-dev libjansson-dev`
  (`libpam-dev` is the virtual package for `libpam0g-dev` on Ubuntu and makes
  the mandatory-PAM intent explicit).
- `docs.yml`: `doxygen`.
- `release.yml`: `meson ninja-build` plus the SQLite/jansson/audit/PAM/systemd
  development headers.

The self-hosted roles are provisioned out of band. The exact set of packages
that appear in `apt-get install` steps across the six workflows is recorded in
[`RUNNER-REQUIREMENTS.json`](../../.github/workflows/RUNNER-REQUIREMENTS.json)
under each role's `apt_packages`; no `ci-slow.yml` job runs `apt-get`. Two
workflow comments matter for provisioning:

- `fuzz-smoke` must **never** call `apt-get`: the job user cannot install
  packages on a locked-down runner, and a bare `apt-get` would fail or mask a
  missing toolchain. Verify Clang with `command -v clang` and a link probe
  using `clang -fsanitize=fuzzer,address`; install
  `libclang-rt-<major>-dev` when the runtime is missing.
- The 8h fuzz job may install Clang only if it is root or has passwordless
  `sudo -n`, and resolves the versioned runtime package from `clang -dumpversion`
  rather than hard-coding a release number.

### sudoers wrapper

On `systemd-vm`, the git user has only two passwordless-sudo command patterns:

```
/usr/local/bin/live-state-systemd.sh ...
/usr/bin/podman pull "^(<exact 12 distro images>)$"
```

The second rule is argv-pinned to the exact 12 distro images pulled by
`distro.yml` `pre-pull-images`; `oci-archive:`, `docker-archive:`, `pull *`,
`podman run`, `podman exec`, `SETENV` and `NOPASSWD: ALL` are forbidden.
For the full rule see `sudoers_rules` in
[`RUNNER-REQUIREMENTS.json`](../../.github/workflows/RUNNER-REQUIREMENTS.json).
Root-owned cleanup of `sessd.service` and `sessdtest` runs inside the wrapper;
the git user has no direct `sudo systemctl` or `sudo userdel` permission.

The workflows invoke it with 16 modes: `--chaos`, `--coverage`,
`--systemd-privileges`, `--containerized`, `--packages`, `--rpm`, `--arch`,
`--alpine`, `--void`, `--gentoo`, `--slackware-build`, `--slackware-install`,
`--aarch64-cross`, `--aarch64-abi`, `--aarch64-system`, and `--musl-build-test`.
Sudoers pins argv to `MODE --staging /opt/sessd/staging/<id>`: the root-only
`--stage BUILD_DIR REPO_DIR [MARKER]` constructor snapshots an unprivileged
checkout into a fresh `0700 root:root` directory under `/opt/sessd/staging`
using `O_NOFOLLOW` fd copying (regular files with `st_nlink == 1`, no `.git`,
symlinks, hardlinks or group/world-write), writes a SHA-256 `receipt.json`, and
prints the stage path. Execution modes re-verify the receipt and staging
invariants before dispatching with `BUILD=<stage>/build` and `ROOT=<stage>/src`;
no `$PWD` or checkout path reaches root argv. `--musl-build-test` instead
dispatches to a root-owned helper (`/opt/sessd/musl-build-test.sh`) that runs
the fixed root-owned `/opt/sessd/musl-build-test-entrypoint.sh` in `alpine:3.22`
with `--cap-drop=ALL` on `<stage>/src` and writes Meson logs to `<stage>/out`
for the anti-SKIP gate (no workflow `sh -c`, no checkout bind mount). The
wrapper - not a blanket sudo - is what keeps repository-controlled shell away
from arbitrary root operations. The `Runner status` steps print the state of
the GitHub runner service (unit `actions.runner.<org>.<name>.service`, see
[`ops/runners/`](../../ops/runners/README.md)) as a diagnostic.

### Residual trust boundary on the VM

Staging closes the root podman invocation (`musl-build-test` no longer runs `sudo podman run ... sh -c`
with `-v "$PWD"`) and the mechanical escape channels: TOCTOU between argv
validation and execution, symlink and hardlink attacks on the staged tree,
`.git` / `gitdir:` metadata and hooks, writable `:Z` checkout mounts, and
`$PWD` in root argv. Those are real hardening wins, but **they are not a trust
boundary**.

The residual risk is architectural: root on `systemd-vm` still executes
payload derived from `HEAD` of `main` (`meson test -C "$BUILD"` and
`tests/integration/*.sh` - packaging recipes, `dpkg-buildpackage`, rootful
`podman --privileged --systemd=always`, `apparmor_parser`, `qemu-system-aarch64`
and `virtiofsd`). `/opt/sessd` is populated from the same git-controlled checkout
during provisioning, so making files root-owned changes who owns the bytes,
not who controls them. `environment: vm` has **no required reviewers**; the
fork guards and `CI - fast summary` required check restrict which ref triggers
a run, not which bytes root executes. A compromised write credential on `main`
therefore still reaches UID 0 on the VM (and `trusted-only` runs its jobs as
UID 0 without a sudoers wrapper at all). See
[Security model: trust of the checkout on self-hosted runners](../security.md#trust-of-the-checkout-on-self-hosted-runners)
for the attacker model and the trust boundary.

### Role split contract (E5)

Full closure of the trust boundary requires four roles: an **unprivileged
`systemd-vm`** for checkout, build and unprivileged tests, plus a **separate
root-only runner** that accepts only a signed/pinned artifact and executes only
root-owned recipes from a pinned `RECIPE_REF`. The 4th role is defined in
[`RUNNER-REQUIREMENTS.json`](../../.github/workflows/RUNNER-REQUIREMENTS.json)
(`schema_version: 2`, `artifact_contract`), but **no workflow job is wired to it
yet**: the three existing roles and their manual-only triggers stay unchanged.

The exact contract of the 4th role:

| Item | Contract |
| :--- | :--- |
| Trust anchor | Offline maintainer GPG key outside the repository and CI host; only the public key is provisioned out of band into `/etc/sessd/keyring/release.gpg` (`0644 root:root`) and the policy into `/etc/sessd/keyring/keyring.json` (`0644 root:root`). No private key in GitHub Secrets, checkout, runner env or `/opt/sessd`. |
| Allowlist | `keyring.json` pins `fingerprint`, `tag_regex`, `pinned_recipe_ref` and `pinned_artifacts` as `(tag, sha256, recipe_ref)` triples; a valid signature alone never authorizes an artifact or a recipe downgrade. |
| Verifier | `tools/dev/verify-dist-artifact.py` (stdlib, ASCII): SHA-256 sidecar check, detached `gpgv` against the root-owned keyring, allowlist check, and tar member policy (no `..`, absolute paths, symlinks/hardlinks, special files, setuid/setgid, `.git`, non-root ownership). Fail-closed JSON verdict, exit 2 on any violation. |
| Importer | `ops/runners/roles/root-only-artifact-import.sh` (root-owned, argv-pinned, no `sh -c`, no checkout): `--tag <vX.Y.Z> --sha256 <64-hex> --recipe-ref <hex-sha> --mode <MODE>`; canonical `v*` release assets only; unpacks into fresh `0700 root:root` `/var/lib/sessd/extracted/<sha256>/` with `--no-same-owner --no-same-permissions`; verifies root-owned recipes under `/opt/sessd/recipes/<RECIPE_REF>/` against `/etc/sessd/recipes-manifest.json` before dispatch. |
| Modes | The 16 pinned `MODE` names select root-owned recipes; no `$PWD`, `_work`, `--stage`, `--staging`, sudoers rule or `sandbox.marker` routing reaches root. |
| Release signing | `release.yml` generates `dist/*.sig` only when `secrets.RELEASE_GPG_KEY` is configured; while unset it logs an explicit notice and skips signing without breaking the current publish. |

Because `.gitattributes` excludes `packaging/**` and `debian` from the dist
tarball, the root-owned recipes carry the packaging trees from the pinned
`RECIPE_REF`; tarball and recipe tree must be bound in the same allowlist.
Until the split lands, treat the VM as part of the trusted computing base
rather than a sandbox for untrusted code.

### Environments

Four environments are declared today, with `privileged` reserved for the 4th
role:
[`RUNNER-REQUIREMENTS.json`](../../.github/workflows/RUNNER-REQUIREMENTS.json)
lists `self-hosted` (the seven heavy `ci-slow.yml` jobs **and the
`fuzz-nightly.yml` `fuzz` job**), `trusted-only` (`rootful`, `pam-rootful`,
`performance`, `pam-latency`), `vm` (`live-systemd-vm`, `sandbox-mac`,
`containerized-sessd` and the `distro.yml` VM jobs), and `release` (only the
`publish` job in `release.yml`; `tarball` and `verify-tarball` declare none).
`privileged` is reserved for the root-only role and is not yet used by any
workflow job. None of the environments has required reviewers yet.
When a second maintainer is available, enable `Required reviewers` on these
environments with `Prevent self-review` ON and `Allow administrators to bypass`
OFF, plus `v*` tag protection; with a single maintainer these settings would
block all manual runs, so they are deferred. Fork-PR safety comes from the
job-level guard repeated on every privileged job:

```yaml
if: github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main'
```

Since no self-hosted workflow has a `pull_request`, `push` or `schedule`
trigger, dispatch is the only entry point; the explicit guard is defense in
depth against any future trigger change or reusable-workflow call. GitHub
evaluates job-level `if` before `needs`, so a skipped dependency would
otherwise skip the whole `distro.yml` chain silently.

### Runner telemetry artifacts

Self-hosted jobs emit small JSON files that let a runner-tuning
pass size and provision hosts without guessing from job names:

- `runner-info.json` - written by the `Record runner info` step on the four
  `sessd-heavy` `ci-slow.yml` jobs (`audit-enabled`, `sanitizers`, `tsan`,
  `valgrind`); carries `job`, `runner_os`, `runner_arch`, `labels` and
  `is_self_hosted`, uploaded as `runner-info-<job>` with `if: always()`.
- `runner-meta.json` - written by the `Emit runner metadata` step on `rootful`,
  `pam-rootful` and `live-systemd-vm`; carries `job`, `labels`,
  `runner_environment`, `needs_root`, `needs_systemd` and `sudoers_wrapper`.
  Keep these literal values in sync with the roles in
  [`RUNNER-REQUIREMENTS.json`](../../.github/workflows/RUNNER-REQUIREMENTS.json),
  from which external tooling provisions sudoers/roles.
- `fuzz-runner-meta.json` / `fuzz-targets.json` - written on every `fuzz` leg
  (see [Fuzzing](#fuzzing)).

### Redact steps on self-hosted jobs

Every log-bearing self-hosted job redacts before uploading: a dedicated
`if: always()` step runs `tools/dev/self_healing.py redact <src> -o <dst>` over
the Meson `testlog.txt`/`testlog.json`/`*.log` (plus `coverage.xml` and
`valgrind-check.log` where relevant) into a `redacted-*` staging directory, and
only those redacted copies are uploaded. This holds for `sanitizers`
(`redacted-sanitizer-logs`), `tsan` (`redacted-tsan-logs`), `valgrind`
(`redacted-valgrind-logs`) and `coverage` (`*.redacted.*`); the gate itself also
sets `"redacted": true` in `coverage-meta.json`. The redactor strips
`Inherited environment:` lines, `PAM_RUSER`, credential key/value pairs,
hex/base64 blobs, and values of secret-looking environment variables.

### Disk and housekeeping

Provision the VM and heavy runners with **at least 256 GB of free disk**. The
manual 8h fuzz run replays and grows corpora for every target in the
`fuzz-nightly.yml` matrix (see [Fuzzing](#fuzzing)),
and `fuzz-nightly.yml` hard-fails when `/tmp` has fewer than 200 GB free. The
aarch64 qemu-system job boots a guest image, and the package jobs unpack
several distro trees. Self-hosted runners keep `/tmp` across jobs, so a
host cron must prune
`/tmp/sessd-fuzz-*`, `/tmp/opencode/sessd-quarantine.json`, stale workspaces,
and old artifacts. These are operational requirements: they are documented
here because the workflow YAML cannot enforce host disk size or host cron.

## Tests

The default Meson build covers `unit`, `unit-heavy` and `integration`
suites; enumerate them with `meson test -C build --list`. The exact count
varies with build options (PAM, shadow, systemd, Python). The fast lane runs the default suite on both Ubuntu runners plus a
minimal build with `-Dshadow=disabled -Dsystemd=disabled -Dpam=disabled
-Daudit=disabled`. The slow lane runs the same suite under ASan+UBSan, TSan
(10x timeout multiplier), Valgrind (`--suite unit` only, via
`tests/integration/valgrind-wrapper.sh`), and `-Daudit=enabled`. `ci.yml` asserts
at least 60 registered tests so a newly added test cannot be silently
unregistered from `meson.build`.

Beyond the stock suite, a set of generative tests under `tests/unit/` and
`tools/dev/` widen coverage. They are registered in `meson.build` and run in the
default suite; `ci.yml` also asserts that no test is registered with
`should_fail: true` (`Verify no expected failures`).

| Class | Test / tool | What it catches |
| :--- | :--- | :--- |
| Unit | `tests/unit/*.c` - dispatch, db, session, config, varlink, pid-monitor, maintenance, shadow, spool, live-state, clients, util | Protocol methods, authorization, state transitions, schema/migrations, degraded DB, framing limits, PID reuse, legacy record parsing |
| Property | `test_wtmp_property.c` + `prop.h` | Y2038 widening (`0x80000000` is 2038, not 1901), invalid-time clamping, LIFO `(user, tty, pid)` pairing, C0/DEL sanitization, byte-exact 384-byte roundtrip, 292-byte lastlog decode. A fixed xorshift32 seed makes every run identical; `test_negative_control_signed_decode` proves a signed decode would be caught |
| Property / fixture generation | `tools/dev/gen_legacy.py` | Deterministic adversarial legacy fixtures: `skew`, `collision`, `oversize`, `truncate`, `y2038`, `neg_usec`, `esc`, `userless`, `orphan`, `noise`, `race`, each with a per-file SHA-256 manifest. Writes an explicit little-endian layout so musl padding cannot corrupt fixtures |
| Fault injection | `test_db_fault_sweep.c` | Cartesian product of 8 write functions x 4 injection stages x 8 SQLite error codes = 256 cases. Asserts mapped errno, no leaked prepared statement, unchanged counters, reason consumed once, and `-EEXIST` for `SQLITE_CONSTRAINT`. `SESSD_FAULT_SWEEP_NEGATIVE_CONTROL` dispatches through a helper that drops `sqlite3_step()` rc, proving the sweep would catch removal of that check |
| State-machine model | `test_session_sm.c` | 512 seeded traces x 8 ops against a reference model over ABSENT/PENDING/CONFIRMED/CLOSED/ABORTED, including abort/prune cutoffs; `test_negative_control` is the refutation case |
| Differential | `tools/dev/run_property_matrix.py` | Feeds the same generated history to every reader (`test-util-wtmp`, `last2 -f`, `lastb2 -f`, `sessd-migrate`, `sessd-inspect --json`, fake-Varlink clients). The oracle is derived from generator parameters, never from a parser's output; every reader must agree with it and with each other. Each seed runs twice and must be byte-equal. Failing seeds are delta-debug shrunk |
| UX / exit-code differential | `test_ux_contract.py` | Actionable errors, exit-code matrix, and help-vs-parser agreement across `sessd`, the four clients, `sessd-inspect`, and `sessd-migrate`. Corruption is reported as exit 3 by `sessd-inspect`, distinct from usage errors (2) |
| Harness self-test | `test_harness_meta.py` + `harness_probe.c` | Drives the C harness as a real process through seven modes (`fail-once`, `no-assert`, `zero-cases`, `mixed`, `poison`, `crash`, `trunc-high`) and asserts exact TAP stdout, stderr, and exit status - so a harness regression changes bytes on the wire |
| Docs <-> code | `test_docs_contract.py` | Seven checks T1-T7: config keys/defaults, SIGHUP-reloadable vs restart-only, CLI option surface, 13 Varlink methods, error declarations, 5 agreeing `api_version` sources, package version copies in man pages and README |
| Fuzz | `tests/fuzz/` | Harnesses are registered in `tests/fuzz/meson.build` and enumerated in the `fuzz-nightly.yml` matrix and `fuzz-targets.json`; see [Fuzzing](#fuzzing) |

### Adding a test

1. Put a C unit test in `tests/unit/`, include `harness.h`, and use `RUN_TEST`
   so the TAP plan/diagnostic contract stays intact. Register it in
   `tests/unit/meson.build` with `test('<name>', <exe>, suite: 'unit')` (or
   `unit-heavy` for slow work). Use `prop.h` and a fixed seed for generative
   cases, and always include a case that must fail when the check is disabled.
2. Put a Python contract test in `tests/unit/` with a `#!/usr/bin/env python3`
   SPDX header and invoke it from Meson with the binaries under test as argv,
   as `test_clients.py` and `test_ux_contract.py` do. Report findings as JSON
   and exit 1 on a real finding.
3. Put an integration test in `tests/integration/` and register it in
   `tests/integration/meson.build`. If the test cannot run in the environment,
   print `SKIP` and exit **77** (Meson SKIP), not 0 - `check_skip_exitcodes.sh`
   enforces this. Gate privileged tests behind `SESSD_*_TEST` env vars set only
   by the rootful jobs.
4. Add a new fuzz target under `tests/fuzz/` with a seeded corpus directory
   `tests/fuzz/corpus/<target>/`, register it in `tests/fuzz/meson.build`, and
   add it to both the smoke loop in `ci-slow.yml` and the matrix in
   `fuzz-nightly.yml` (with its `max_len`).
5. If the test changes a documented surface (config keys, CLI options, Varlink
   methods/errors, `api_version`, versions), update the docs in the same change
   or `test_docs_contract.py` will fail.
6. Run `bash tools/dev/check.sh --full` locally before opening a PR, and
   `bash tools/dev/check.sh --ci` to reproduce the GitHub gate set.

See [unit-integration.md](../testing/unit-integration.md) and
[overview.md](../testing/overview.md) for the stock-suite commands.

## Gates

`tools/dev/check.sh` is the single local entry point. Modes: `--quick`
(build-free), `--full` (everything), `--ci` (the GitHub gate set), plus the
`--fix` and `--mutation` modifiers. Every selected gate runs even if an earlier
one failed; results are collected in a table. Missing optional tools and
unavailable inputs are reported as `SKIP`, not silently dropped.

Some checks fail the build; others only report findings as JSON artifacts under
`debt-gates` and never block a PR. Those non-blocking checks exist to make existing
findings visible file by file - each finding names the exact file and line,
so you can fix what you touch without having to clean up the whole baseline
first.

| Gate | Tool | Where it runs |
| :--- | :--- | :--- |
| `rot-gate` | `tools/dev/rot-gate.py` | `ci.yml` (`--json-out rot-gate.json`, report-only). Seven checks (golden updates, SKIP accounting, test liveness, Meson registration, fixture coverage, assert vitality, wrap integrity) report outstanding findings |
| `lcov-exclusions` | `tools/dev/check_lcov_exclusions.py --check` | `ci.yml` (`--json`, report-only). Every `LCOV_EXCL_LINE/BR_LINE/START/STOP` marker must carry `/* LCOV_EXCL_...: <reason>[, test:<name>] */` with a reason in `impossible`, `fault-injection`, `compiler-artifact`; `test:` must name a Meson-declared test. `--allowed-new` grandfathers `tools/dev/lcov-exclusions.baseline` (absent so far). Current baseline has 57 findings |
| `coverage-ratchet` | `tools/dev/check_coverage_ratchet.py` | `ci-slow.yml` `coverage` (`--check --json-out coverage-ratchet.json`, plus `--diff-gate BASE_REF` on PRs). Fails if a file loses covered lines or branches, or a new file has 0% branch coverage. `--diff-gate` requires changed `.c` files to meet `max(baseline, 85)%` line and `max(baseline, 60)%` branch coverage; `--verify-freshness` rejects `.gcda` older than the test binary; `--update-baseline` writes a new snapshot (manual only). The same job enforces the project floors of 85% line / 50% branch with `gcovr` |
| `mutation-gate` | `tools/dev/mutation_gate.py --score` | Manual `ci-slow.yml` `coverage` (`if: github.event_name == 'workflow_dispatch'`). 16 registered mutations (`tools/dev/mutations.json`), P0 score must reach 100%; isolated sandbox under `/tmp/opencode`, never mutates the checkout |
| `self-healing` | `tools/dev/self_healing.py redact` | Explicit `if: always()` redact steps run before artifact upload on the log-bearing self-hosted jobs; see [Redact steps on self-hosted jobs](#redact-steps-on-self-hosted-jobs). `triage` / `annotate` / `bisect` / `flaky` (3x repeat with a 7-day quarantine manifest at `/tmp/opencode/sessd-quarantine.json`) are available as local incident tools |
| `harness-meta` | `tests/unit/test_harness_meta.py` | Meson unit test (`harness-probe` is a registered executable). Asserting exact TAP bytes guards three fixed defects in `harness.h` (unasserted case, zero cases, int64 truncation) |
| `docs-contract` | `tests/unit/test_docs_contract.py` | Meson unit test and explicit `ci.yml` `gates` step. T1-T7 cover config keys/defaults, restart-only vs reloadable, CLI help, 13 Varlink methods, api_version, and version numbers. T5 verifies that every referenced `io.sessd.Error.*` code is declared in the IDL |
| `skip-exitcodes` | `tools/dev/check_skip_exitcodes.sh` | `ci.yml` `gates`. Statically scans `tests/integration/*.sh`/`*.py`: an emitted `SKIP` followed by `exit 0` / `return 0` is a false PASS and fails the gate; `exit 77` / `sys.exit(77)` is required. Current tree has 0 SKIP-as-PASS findings |
| `golden-immutable` | `tools/dev/check_golden_immutable.sh` | `ci.yml` `gates`. Fails on dirty `tests/fixtures/`, on `*_UPDATE=1` combined with a CI marker (`CI`, `GITHUB_ACTIONS`, `FORGEJO_ACTIONS`, ...), and on a `*_golden.sh` that registers zero cases; warns on an all-empty `.out`/`.err` with `rc=0` |
| `nofollow` | `tools/dev/check_nofollow.sh` | `ci.yml` `gates`. Checks that `src/db.c` opens the lock path with `O_NOFOLLOW`, that `src/varlink/varlink_server.c` sets socket mode with `umask` around `bind()` instead of a path-based `chmod()`, and that `src/pam/spool.c` / `src/shadow.c` / `src/main.c` have no `lstat(path) -> chmod(path)` TOCTOU races (use fd-based `fchmod`). Current tree has 0 findings |
| `NOLINT link check` | `tools/dev/check-nolint.py` | `check.sh --quick`. Insecure-API suppressions must cite `https://github.com/llvm/llvm-project/issues/64027`; bare `NOLINT` is rejected. Currently 88 suppressions, 0 findings |

`version.sh check`, `check-shebangs.sh`, `check-adr-refs.sh`, `clang-format`,
`clang-tidy`, Doxygen (0 warnings/errors, `WARN_AS_ERROR=YES`) and
`audit_public_headers.py` are the stable gates. `check-adr-refs.sh` runs through
`check.sh`; it verifies that every `ADR-NNNN` reference resolves to a record in
`docs/adr/`.

## Fuzzing

The smoke run and the 8h fuzz run serve different purposes; both are required.

- **Seeded smoke** - `fuzz-smoke` in `ci-slow.yml`. After verifying the Clang
  runtime, it configures `CC=clang meson setup build-fuzz -Dtests=false
  -Dfuzz=true -Dpam=disabled`, tidies the harness sources against
  `build-fuzz/compile_commands.json`, then runs each harness for 60 seconds
  with `-seed=1 -runs=10000 -max_total_time=60 -timeout=10 -rss_limit_mb=2048
  -error_exitcode=1` over a fresh copy of the committed seed corpus from
  [`tests/fuzz/corpus/`](../../tests/fuzz/corpus/). `max_len` and the authoritative
  target list come from the `fuzz-nightly.yml` matrix and `fuzz-targets.json`.
  A crash, sanitizer report, or leak fails the job; crashes are uploaded as
  `fuzz-crashes-slow`. The harnesses named in that matrix are listed as a
  local example in [fuzzing.md](../testing/fuzzing.md).
- **8h fuzz run** - `fuzz-nightly.yml` (manual dispatch). Each target gets `-max_total_time=28800`
  (8h) with `-fork=2 -reload=0`, `-ignore_ooms=0 -ignore_timeouts=0`, and a
  `timeout --signal=INT --kill-after=60s 30000` backstop plus a 510-minute job
  timeout. `ulimit -c 0` prevents multi-GB core dumps from filling the shared
  disk; a best-effort `systemd-run --scope -p MemoryMax=4G -p CPUQuota=200%`
  cages the process. `UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1` and
  `LSAN_OPTIONS=exitcode=1:print_suppressions=0` make reports fatal.

**Corpus lifecycle.** Before each 8h fuzz run the job starts from clean
`/tmp/sessd-fuzz-{corpus,artifacts,quarantine}` directories. With `GH_TOKEN`
and the `gh` CLI it downloads the most recent completed fuzz run's
`fuzz-corpus-<target>` artifact; a failed run still uploaded its grown corpus
because that step is `if: always()`. Files named `crash-*`, `oom-*`,
`timeout-*`, or `leak-*` are moved into the quarantine directory instead of
being merged. The remaining units are merged with `-merge=1` into the writable
run corpus together with the committed seed. Each run uploads the grown corpus
(`if: always()`, 14-day retention) and the crash/quarantine directory
(`if: failure()`, 90-day retention).

**Crash -> seed -> regression.** A minimized crash artifact is committed under
`tests/fuzz/corpus/<target>/` and paired with a regression test where possible.
The harness must terminate cleanly: a timeout or OOM is a failure, not a skip.
Quarantined failure units are never replayed as new findings - they are only
uploaded for triage. Every harness is registered in `tests/fuzz/meson.build`
and present in both workflows; the `fuzz-nightly.yml` matrix `include` and its
`fuzz-targets.json` manifest are the authoritative source for the target list
and per-target `max_len`.

**Fuzz reports.** The `fuzz` job writes
`fuzz-targets.json` (target, `max_len`, corpus and quarantine paths)
and `fuzz-runner-meta.json` (free `/tmp` GB, clang version, ASan-runtime presence,
`ok`) on every matrix leg. The smoke job writes one `fuzz-smoke/<target>.json`
per target (`rc`, `crashes_found`, `max_len`) uploaded as
`fuzz-smoke-results-slow`, so the exact target list and their limits are
inspectable without reading the log.

See [fuzzing.md](../testing/fuzzing.md) for local build and run commands.

## JSON artifacts

Beyond the human-readable logs, every workflow emits JSON artifacts so CI
results can be checked or reproduced locally without scraping text output.
Roles, images, fuzz targets and environments are published in
[`RUNNER-REQUIREMENTS.json`](../../.github/workflows/RUNNER-REQUIREMENTS.json);
the per-run reports below are uploaded from the jobs that produce them:

| Artifact | Producing job | Contents |
| :--- | :--- | :--- |
| `gates/summary.json` (+ `gates/<name>.json`) | `ci.yml` `gates` | One row per blocking gate (`gate`, `rc`, `ok`); the single aggregate of `gates.log` |
| `runner-info.json` | `ci-slow.yml` heavy jobs | OS/arch/labels/`is_self_hosted` (see [Runner telemetry artifacts](#runner-telemetry-artifacts)) |
| `runner-meta.json` | `ci-slow.yml` `rootful`, `pam-rootful`, `live-systemd-vm` | Role contract: environment, `needs_root`, `needs_systemd`, `sudoers_wrapper` |
| `coverage-meta.json` | `ci-slow.yml` `coverage` | Line/branch %, `ratchet_ok`, `mutation_score_or_null`, `redacted: true` |
| `mutation-score.json` | `ci-slow.yml` `coverage` (manual dispatch) | `rc`, `score`, `killed`/`total`, raw results |
| `fuzz-targets.json` | `fuzz-nightly.yml` `fuzz` | Target list with `max_len`, corpus and quarantine paths |
| `fuzz-runner-meta.json` | `fuzz-nightly.yml` `fuzz` | Free `/tmp` GB, clang version, ASan presence, `ok` |
| `fuzz-smoke/<target>.json` | `ci-slow.yml` `fuzz-smoke` | Per-target `rc`, `crashes_found`, `max_len` (uploaded as `fuzz-smoke-results-slow`) |
| `distro-manifest.json` | `distro.yml` `matrix-manifest` | Authoritative list of images/host targets/qemu guest (see the `matrix-manifest` job) |
| `package-result.json` | `distro.yml` package/aarch64 jobs | `distro`, `image`, `rc`, `artifact_path` per job |
| `release-manifest.json` | `release.yml` `tarball` | Version, tarball path, SHA-256, licensing files checked, `checksum_valid` |
| `verify-result.json` | `release.yml` `verify-tarball` | `ok` plus copyright/license checks of the unpacked tarball |
| `publish-gate.json` | `release.yml` `publish` | Ref, tag, `trusted`, `ok` - the trusted-ref/anti-overwrite verdict |
| `docs-links.json` | `docs.yml` `docs` | Checked-link count and broken-link list |
| `license-audit.json` | `docs.yml` `docs` | Required files, SPDX presence, legacy-`LICENSE` absence, `passed` |

`docs.yml` also emits `doxygen-audit.json` and `public-headers-audit.json`, and
`ci.yml` uploads the non-blocking reports (`rot-gate.json`, `lcov-exclusions.json`,
`nolint.json`) under `debt-gates`. Every report is
uploaded with `if: always()` where a failure verdict still needs to be
inspectable.

## Branch protection

- **`CI - fast summary` is the required check.** It is the `summary` job in
  `ci.yml`, gated by `if: ${{ !cancelled() }}` and `needs: [gates, build-test,
  pam-docs-gate]`. It fails unless all three upstream results are `success`,
  so one aggregated check gives stable branch-protection configuration even
  though `build-test` is a hyphenated job id (accessed with bracket notation:
  `needs['build-test'].result`).
- The `pam-docs-gate` job treats `libpam` as mandatory. It runs
  `pam_docs_no_die.sh`, builds with `-Dpam=enabled`, runs `pam-authfail-stack`,
  and parses `testlog.json` to reject a `SKIP` (exit 77) or a missing result -
  Meson otherwise reports exit 77 as SKIP and still exits 0.
- [`CODEOWNERS`](../../.github/CODEOWNERS) assigns `@bakshansky` to
  `.github/workflows/`, `.github/CODEOWNERS`, `tools/dev/`, `tests/unit/`,
  `tests/fuzz/`, and `tests/integration/`. Documentation paths are not
  currently covered by a code-owner rule.

## Coverage notes

All required checks now run in GitHub Actions. A few jobs need privileged
runners and are therefore restricted to the self-hosted `trusted-only` and
`systemd-vm` pools:

| Check | Workflow job | Runner | Why it needs a privileged runner |
| :--- | :--- | :--- | :--- |
| **sandbox / MAC** | `sandbox-mac` (`ci-slow.yml`) | `systemd-vm` | AppArmor/SELinux enforcement via `sessd_package_test.sh` with the root-owned `/etc/sessd/sandbox-vm.marker` staged into `/opt/sessd/staging/<id>`; needs the VM's privileged wrapper and a booted LSM |
| **performance** | `performance` (`ci-slow.yml`) | `trusted-only` | 1M-session fixture (~768 MB) measuring query latency, startup, migration and RSS; must run without competing jobs |
| **load** | `load-throughput` in `performance` | `trusted-only` | 1 writer + 10 readers with avg/p99 budgets; gated by `SESSD_LOAD_TEST=1` and root |
| **pam-latency** | `pam-latency` (`ci-slow.yml`) | `trusted-only` | Real PAM-stack open/close series via `pam_rootful_alpine.sh`; needs an Alpine/musl rootful runner |
| **containerized** | `containerized-sessd` (`ci-slow.yml`) | `systemd-vm` | Rootful Podman with `--pid=host --network=host`; needs a dedicated trusted VM |
| **systemd privileges** | `live-systemd-vm` (`ci-slow.yml`) | `systemd-vm` | Exact capability-mask check needs real systemd PID 1; `trusted-only` has no PID 1, so it stays VM-only |

Host-level details (GRUB cmdline, securityfs, LSM userspace tools) are checked
by `ops/runners/roles/systemd-vm.sh` and documented in
[`ops/runners/notes/MAC-HOST-SETUP.md`](../../ops/runners/notes/MAC-HOST-SETUP.md).

### Remaining work

1. **Keep non-blocking checks honest.** `rot-gate`, `lcov-exclusions` and `nolint`
   report into `debt-gates` without failing the build; their findings name the
   exact file and line so they can be fixed directly. Promote one to a blocking
   gate only when its baseline is clean.
2. **Keep the fuzz surface complete.** Every harness is registered in
   `tests/fuzz/meson.build` and runs in both the smoke loop and the 8h fuzz
   matrix. Committed seed corpora live in [`tests/fuzz/corpus/`](../../tests/fuzz/corpus/),
   one directory per target; the target list and `max_len` come from
   `fuzz-targets.json` and the `fuzz-nightly.yml` matrix. Any future target must
   be added to that matrix `include`, `fuzz-targets.json`, and the smoke loop with
   matching `max_len`.
3. **Keep the single required check.** New lanes should report into or be
   added to the `summary` aggregation, not create extra branch-protection
   rules. The `sessd-vm` group must stay shared and non-cancelling across all
   VM workflows.

## Local equivalents

Configure, build, and test with the commands in
[build.md](../development/build.md#configure-and-build) and
[Test](../development/build.md#test), then run the local check modes:

```sh
bash tools/dev/check.sh --quick
bash tools/dev/check.sh --ci
```

A sanitizer report, leak, crash, fuzz finding, failing golden, package
install/remove failure, MAC denial, or performance budget regression fails the
job. A test that cannot run in its environment prints an explicit `SKIP` with a
reason; a skip is never converted into a silent pass.
