<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# GitHub Actions CI

This page describes the GitHub Actions pipeline under `.github/workflows/`.
Every lane runs on disposable GitHub-hosted VMs (`ubuntu-latest`,
`ubuntu-24.04`, `ubuntu-22.04`, `ubuntu-24.04-arm`); privileged checks use
direct `sudo -n` on those ephemeral runners. There are no persistent runner
hosts, no wrapper layer, and no host provisioning tree. See
[Runner requirements](#runner-requirements) and
[Coverage notes](#coverage-notes) for the role split and privilege boundary.

The workflows under `.github/workflows/` are:

| Workflow | Purpose |
| :--- | :--- |
| `ci-fast.yml` - **CI - fast** | GitHub-hosted gates, a two-runner build/test matrix, the mandatory-PAM documentation/stack gate, and the single required summary check (`CI - fast summary`) |
| `ci-deep.yml` - **CI - deep** | manual 17-job deep check suite on disposable GitHub-hosted VMs: audit backend, sanitizers, Valgrind, coverage, fuzz smoke, Doxygen, rootful/PAM/systemd/containerized integration, performance, native aarch64, musl, the `distro-manifest.json` matrix manifest, and the enforcing-AppArmor sandbox/MAC check |
| `fuzz.yml` - **Fuzz** | manual 11-target x 30-minute libFuzzer run on `ubuntu-latest` with `max-parallel: 4`, a corpus restored via `gh run download` from the previous completed run, and 14-day corpus artifact retention (see [Fuzzing](#fuzzing)) |
| `docs.yml` - **Docs** | pull-request Doxygen build and public-header audit on a GitHub-hosted runner |
| `release.yml` - **Release** | `ci-gate` (requires green `ci-fast`, `ci-deep` and `fuzz` for the tagged commit), reproducible source tarball, self-containment verification, and `gh release create` on `v*` tags |

Only `ci-fast.yml` and `docs.yml` run for fork pull requests. The three
privileged or long-running workflows (`ci-deep.yml`, `fuzz.yml`,
`release.yml`) have no `schedule` trigger, no cron jobs, and no `workflow_call`
trigger; `ci-deep.yml` and `fuzz.yml` run only on manual
`workflow_dispatch`, and `fuzz.yml` additionally pins the job-level
`github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main'`
guard on `main` or `v*` tags as defense in depth (tags are needed by the
`release.yml` `ci-gate`).

## Lanes

| Lane / workflow | Trigger | Runner | Jobs | Environment | Concurrency |
| :--- | :--- | :--- | :--- | :--- | :--- |
| [`ci-fast.yml`](../../.github/workflows/ci-fast.yml) (fast) | `push` `**` + `v*` tags, `pull_request`, `workflow_dispatch` | `ubuntu-latest`; `ubuntu-24.04`, `ubuntu-22.04` | `gates`, `build-test` (2x matrix), `pam-docs-gate`, `summary` | none | `fast-${{ github.ref }}`, cancel in progress |
| [`ci-deep.yml`](../../.github/workflows/ci-deep.yml) | `workflow_dispatch` only (manual, no push/schedule) | `ubuntu-latest` x16, `ubuntu-24.04-arm` x1 | `audit-enabled`, `sanitizers`, `tsan`, `valgrind`, `coverage`, `fuzz-smoke`, `docs`, `rootful`, `pam-rootful`, `performance`, `live-systemd-vm`, `pam-latency`, `containerized-sessd`, `matrix-manifest`, `aarch64-native`, `musl-build-test`, `sandbox-mac` | none | `ci-deep-${{ github.ref }}`, **no cancellation** |
| [`fuzz.yml`](../../.github/workflows/fuzz.yml) | `workflow_dispatch` only (manual, no push/schedule) | `ubuntu-latest`, `max-parallel: 4`; 11 targets from the `matrix.target` / `include` entries | `fuzz` (targets from the matrix and `fuzz-targets.json`) | none | `fuzz`, no cancellation |
| [`docs.yml`](../../.github/workflows/docs.yml) | `pull_request`, `push` `main`, `workflow_dispatch` | `ubuntu-latest` | `docs` | none | `docs-${{ github.ref }}`, cancel in progress |
| [`release.yml`](../../.github/workflows/release.yml) | `push` `v*` tags, `workflow_dispatch` | `ubuntu-latest` | `ci-gate`, `tarball`, `verify-tarball`, `publish` | `release` (`publish` only; `tarball`/`verify-tarball` have none) | `release-${{ github.ref }}`, no cancellation |

Job names and runner labels above are transcribed from the `jobs:` blocks of
the linked YAML files. Derive the authoritative job list with
`grep -nE '^  [a-zA-Z0-9_-]+:$' .github/workflows/<file>.yml`.

Notes on the table:

- `ci-fast.yml` deliberately does not duplicate the deep rootful, architecture,
  musl or MAC checks; all 17 of those jobs live in `ci-deep.yml`.
- `ci-deep.yml` runs directly on disposable GitHub-hosted VMs with `sudo -n`
  and needs no shared mutable host state or wrapper layer. Its
  `ci-deep-${{ github.ref }}` group is non-cancelling so an in-progress deep
  run is not cut short by a later dispatch.
- `matrix-manifest` in `ci-deep.yml` writes the authoritative
  `distro-manifest.json`, whose two entries are `aarch64-native` on
  `ubuntu-24.04-arm` and `musl-build-test` in `alpine:3.22` on
  `ubuntu-latest`; the manifest is uploaded as `distro-manifest`. Native
  aarch64 replaces the old QEMU/cross builds, and the musl job runs in
  `alpine:3.22` via `sudo -n podman run --cap-drop=ALL` with a read-only
  checkout bind mount.
- `fuzz.yml` requests `actions: read` in addition to `contents: read`
  so `gh run list` / `gh run download` can restore the previous corpus.
  `release.yml` alone requests `contents: write` for `gh release create`; it
  deliberately does not request OIDC (`id-token: write`).
- `ci-deep.yml` and `release.yml` set `defaults.run.shell: bash` workflow-wide
  (and the `fuzz` job in `fuzz.yml` sets it at job level), so pipefail
  and other bash constructs apply to every `run` step. The other workflows set
  `shell: bash` on the individual steps that need it.

## Runner requirements

There is exactly one role, `github-hosted`: disposable GitHub-hosted Ubuntu
VMs. No other role exists and there are no persistent runner hosts.

| Role | Shape / capabilities | Work it runs |
| :--- | :--- | :--- |
| `github-hosted` | `ubuntu-latest`, `ubuntu-24.04`, `ubuntu-22.04`, `ubuntu-24.04-arm`; apt via `sudo -n`, rootful `sudo -n` for disposable-VM tests, real systemd PID 1 (`live-systemd-vm`), native aarch64 (`ubuntu-24.04-arm`), Podman (`musl-build-test`, `containerized-sessd`), `gh` CLI for corpus restore; no secrets exposed to fork PRs | All 5 workflows: `ci-fast.yml`, `ci-deep.yml`, `fuzz.yml`, `docs.yml`, `release.yml` |

The `docs` job id exists in both `ci-deep.yml` and `docs.yml` as two distinct
GitHub-hosted jobs. The workflow YAML files themselves are the single source
of truth for job lists, runner labels, environments and concurrency groups.

`ci-slow.yml`, `distro.yml`, `sandbox-mac.yml` and the old `ci.yml` are
deleted or replaced. There are no other runner roles, no provisioning tree,
and no root wrapper rules: `sudoers_rules` is empty and
`sudoers_wrappers` is empty. `systemd-privileges` runs on the disposable
GitHub-hosted `live-systemd-vm` job using `sudo -n` on real systemd PID 1.

### apt packages

Every job installs its own dependencies on the disposable VM:

- `ci-fast.yml` gates: `doxygen` via `sudo apt-get`, plus pinned
  `clang-format==23.1.8` and `clang-tidy==23.1.8` from PyPI (`pip install
  --user --break-system-packages`).
- `ci-fast.yml` build/test: `meson ninja-build ccache clang libsqlite3-dev
  libjansson-dev libaudit-dev libpam0g-dev libsystemd-dev python3`, plus
  `clang-tidy==23.1.8` via pip for the `ubuntu-24.04` leg.
- `ci-fast.yml` PAM gate: `meson ninja-build libpam-dev libsqlite3-dev
  libjansson-dev` (`libpam-dev` is the virtual package for `libpam0g-dev` on
  Ubuntu and makes the mandatory-PAM intent explicit).
- `ci-deep.yml`: `build-essential meson ninja-build pkg-config valgrind gcovr
  clang clang-tidy doxygen libsqlite3-dev libjansson-dev libpam0g-dev
  libsystemd-dev libaudit-dev python3` via `sudo -n apt-get` on the bulk of
  jobs; `aarch64-native` installs its build dependencies on
  `ubuntu-24.04-arm`; `musl-build-test` installs its apk dependencies inside
  `alpine:3.22` via `sudo -n podman run`; `sandbox-mac` installs
  `apparmor apparmor-utils` via `sudo -n apt-get`.
- `fuzz.yml`: `clang meson ninja-build libsqlite3-dev libjansson-dev
  libpam0g-dev libsystemd-dev libaudit-dev python3` via `sudo -n apt-get`,
  with `libclang-rt-<major>-dev` installed if the link probe finds no ASan
  runtime.
- `docs.yml`: `doxygen`.
- `release.yml`: `meson ninja-build` plus the SQLite/jansson/audit/PAM/systemd
  development headers.

Each workflow installs its own packages in its `apt-get install` steps. Both
`fuzz-smoke` (in `ci-deep.yml`)
and the 30m `fuzz` job (in `fuzz.yml`) verify the toolchain with
`command -v clang` and a link probe using
`clang -fsanitize=fuzzer,address`, failing closed when the ASan/libFuzzer
runtime is missing.

### Residual trust boundary

Root is available on every `ci-deep.yml` job via `sudo -n`, and on the
`fuzz.yml` install step, because those jobs run repository-controlled
code on disposable GitHub-hosted VMs; no persistent runner host ever executes
a checkout. The `sandbox-mac` job installs and enables `apparmor.service` with
`sudo -n` on a disposable VM and runs the checkout's sandbox/MAC scripts as
root; SELinux Enforcing requires a custom boot cmdline (`security=selinux`)
and is **not** exercised in CI.

This is a residual risk, not a mitigated one: `release` has **no required
reviewers**, and the only required branch-protection check is
`CI - fast summary` on GitHub-hosted runners. These control *which ref* is
tested, not *which bytes* run as root. A compromised write credential on `main`
therefore still reaches root on a disposable GitHub-hosted VM. See
[Security model: trust of the checkout on CI runners](../security.md#trust-of-the-checkout-on-ci-runners)
for the attacker model and the trust boundary. Full closure requires a
root-only runner that accepts only a signed/pinned artifact (dist tarball +
SHA-256/signature from a root-owned keyring) and runs only root-owned recipes
provisioned from a pinned release tag.

### Environments

Only the `release` environment is used, on the `publish` job in `release.yml`
(`tarball` and `verify-tarball` declare none), with no required reviewers.
Every other job, including the rootful `ci-deep.yml` jobs and the `fuzz` job,
declares no environment. `release` is a label used to scope protected
publishing, not an approval gate. Fork-PR safety comes from the job-level guard
on the `fuzz` job:

```yaml
if: github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main'
```

Since `fuzz.yml` has no `pull_request`, `push` or `schedule` trigger,
dispatch is the only entry point; the explicit guard is defense in depth
against any future trigger change or reusable-workflow call.

### Runner telemetry artifacts

`runner-info.json` is written by the `Record runner info` step on the four
`ci-deep.yml` jobs (`audit-enabled`, `sanitizers`, `tsan`, `valgrind`); it
carries `job`, `runner_os`, `runner_arch`, and `labels` (`ubuntu-latest`), and
is uploaded as `runner-info-<job>` with `if: always()`. `fuzz-targets.json` is
written on every `fuzz.yml` `fuzz` leg (see [Fuzzing](#fuzzing)).

### Redact steps on log-bearing jobs

Every log-bearing `ci-deep.yml` job that uploads test output redacts before
uploading: an `if: always()` step runs `tools/dev/self_healing.py redact <src>
-o <dst>` over the Meson `testlog.txt`/`testlog.json`/`*.log` (plus
`valgrind-check.log` and `coverage.xml` where relevant) into a `redacted-*`
staging directory, and only those redacted copies are uploaded. This holds for
`sanitizers` (`redacted-sanitizer-logs`), `tsan` (`redacted-tsan-logs`),
`valgrind` (`redacted-valgrind-logs`) and `coverage` (`*.redacted.*`); the gate
itself also sets `"redacted": true` in `coverage-meta.json`. The redactor
strips `Inherited environment:` lines, `PAM_RUSER`, credential key/value pairs,
hex/base64 blobs, and values of secret-looking environment variables.

### Disk and housekeeping

GitHub-hosted runners are ephemeral, so no host cron or `/tmp` pruning is
required. The manual 30m fuzz workflow runs `max-parallel: 4` to stay within the
runner's local disk (about 14 GB free), starts each leg from clean
`/tmp/sessd-fuzz-<target>`, `/tmp/sessd-fuzz-artifacts/<target>` and
`/tmp/sessd-fuzz-quarantine/<target>` directories, and sets `ulimit -c 0` so a
crashing harness cannot fill the disk with core dumps. Grown corpora are
persisted via `actions/upload-artifact` with 14-day retention and restored on
the next run via `gh run download`; crash/quarantine artifacts use 90-day
retention. See [Fuzzing](#fuzzing).

## Tests

The default Meson build covers `unit`, `unit-heavy` and `integration`
suites; enumerate them with `meson test -C build --list`. The exact count
varies with build options (PAM, shadow, systemd, Python). The fast lane runs
the default suite on both Ubuntu runners plus a minimal build with
`-Dshadow=disabled -Dsystemd=disabled -Dpam=disabled -Daudit=disabled`.
`ci-deep.yml` runs the same suite under ASan+UBSan, TSan (10x timeout
multiplier), Valgrind (`--suite unit` only, via
`tests/integration/valgrind-wrapper.sh`), `-Daudit=enabled`, native aarch64,
and musl in `alpine:3.22`. `ci-fast.yml` asserts at least 60 registered tests
so a newly added test cannot be silently unregistered from `meson.build`.

Beyond the stock suite, a set of generative tests under `tests/unit/` and
`tools/dev/` widen coverage. They are registered in `meson.build` and run in the
default suite; `ci-fast.yml` also asserts that no test is registered with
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
| Fuzz | `tests/fuzz/` | Harnesses are registered in `tests/fuzz/meson.build` and enumerated in the `fuzz.yml` matrix and `fuzz-targets.json`; see [Fuzzing](#fuzzing) |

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
   add it to the smoke loop in `ci-deep.yml`, the matrix in
   `fuzz.yml` (with its `max_len`), and `fuzz-targets.json`.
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
`debt-gates` and never block a PR. Those non-blocking checks exist to make
existing findings visible file by file - each finding names the exact file and
line, so you can fix what you touch without having to clean up the whole
baseline first.

| Gate | Tool | Where it runs |
| :--- | :--- | :--- |
| `check-sh` | `bash tools/dev/check.sh --quick` | `ci-fast.yml` `gates` (`run_gate check-sh text ...`, aggregated in `gates/summary.json`) |
| `version` | `bash tools/dev/version.sh check` | `ci-fast.yml` `gates` (`run_gate version text ...`) |
| `adr-refs` | `bash tools/dev/check-adr-refs.sh` | `ci-fast.yml` `gates` (`run_gate adr-refs text ...`); verifies that every `ADR-NNNN` reference resolves to a record in `docs/adr/` |
| `shebangs` | `bash tools/dev/check-shebangs.sh --json --check` | `ci-fast.yml` `gates` (`run_gate shebangs native ...`) |
| `spdx-headers` | `python3 tools/dev/check_spdx_headers.py` | `ci-fast.yml` `gates` (`run_gate spdx-headers text ...`) |
| `ci-policy` | `python3 tools/dev/check_ci_policy.py` | `ci-fast.yml` `gates` (`run_gate ci-policy text ...`). Enforces CODEOWNERS rules, no `self-hosted` label, no `workflow_call`, and no `sh -c`/`bash -c` wrappers in workflow `run:` bodies |
| `rot-gate` | `tools/dev/rot-gate.py` | `ci-fast.yml` `gates` (`--json-out rot-gate.json`, report-only, uploaded under `debt-gates`). Seven checks (golden updates, SKIP accounting, test liveness, Meson registration, fixture coverage, assert vitality, wrap integrity) report outstanding findings |
| `lcov-exclusions` | `tools/dev/check_lcov_exclusions.py --check` | `ci-fast.yml` `gates` (`--json > lcov-exclusions.json`, report-only, uploaded under `debt-gates`). Every `LCOV_EXCL_LINE/BR_LINE/START/STOP` marker must carry `/* LCOV_EXCL_...: <reason>[, test:<name>] */` with a reason in `impossible`, `fault-injection`, `compiler-artifact`; `test:` must name a Meson-declared test. `--allowed-new` grandfathers the markers listed in `tools/dev/lcov-exclusions.baseline` |
| `nolint` | `tools/dev/check-nolint.py` | `ci-fast.yml` `gates` (`--json > nolint.json`, report-only, uploaded under `debt-gates`). Insecure-API suppressions must cite `https://github.com/llvm/llvm-project/issues/64027`; bare `NOLINT` is rejected |
| `coverage-ratchet` | `tools/dev/check_coverage_ratchet.py` | `ci-deep.yml` `coverage` (`--check --json-out coverage-ratchet.json`, plus `--diff-gate` on dispatch). Fails if a file loses covered lines or branches, or a new file has 0% branch coverage. `--diff-gate` requires changed `.c` files to meet `max(baseline, 85)%` line and `max(baseline, 60)%` branch coverage; `--verify-freshness` rejects `.gcda` older than the test binary; `--update-baseline` writes a new snapshot (manual only). The same job enforces the project floors of 85% line / 50% branch with `gcovr` |
| `mutation-gate` | `tools/dev/mutation_gate.py --score` | Manual `ci-deep.yml` `coverage` (`workflow_dispatch` only). 16 registered mutations (`tools/dev/mutations.json`), P0 score must reach 100%; isolated sandbox under `/tmp/sessd-scratch`, never mutates the checkout |
| `self-healing` | `tools/dev/self_healing.py redact` | Explicit `if: always()` redact steps run before artifact upload on the log-bearing `ci-deep.yml` jobs; see [Redact steps on log-bearing jobs](#redact-steps-on-log-bearing-jobs). `triage` / `annotate` / `bisect` / `flaky` (3x repeat with a 7-day quarantine manifest at `/tmp/sessd-scratch/sessd-quarantine.json`) are available as local incident tools |
| `harness-meta` | `tests/unit/test_harness_meta.py` | Meson unit test (`harness-probe` is a registered executable). Asserting exact TAP bytes guards three fixed defects in `harness.h` (unasserted case, zero cases, int64 truncation) |
| `docs-contract` | `tests/unit/test_docs_contract.py` | Meson unit test and explicit `ci-fast.yml` `gates` step (via `check.sh --quick`). T1-T7 cover config keys/defaults, restart-only vs reloadable, CLI help, 13 Varlink methods, api_version, and version numbers. T5 verifies that every referenced `io.sessd.Error.*` code is declared in the IDL |
| `skip-exitcodes` | `tools/dev/check_skip_exitcodes.sh` | `ci-fast.yml` `gates`. Statically scans `tests/integration/*.sh`/`*.py`: an emitted `SKIP` followed by `exit 0` / `return 0` is a false PASS and fails the gate; `exit 77` / `sys.exit(77)` is required. Current tree has 0 SKIP-as-PASS findings |
| `golden-immutable` | `tools/dev/check_golden_immutable.sh` | `ci-fast.yml` `gates`. Fails on dirty `tests/fixtures/`, on `*_UPDATE=1` combined with a CI marker (`CI`, `GITHUB_ACTIONS`, `FORGEJO_ACTIONS`, ...), and on a `*_golden.sh` that registers zero cases; warns on an all-empty `.out`/`.err` with `rc=0` |
| `nofollow` | `tools/dev/check_nofollow.sh` | `ci-fast.yml` `gates`. Checks that `src/db.c` opens the lock path with `O_NOFOLLOW`, that `src/varlink/varlink_server.c` sets socket mode with `umask` around `bind()` instead of a path-based `chmod()`, and that `src/pam/spool.c` / `src/shadow.c` / `src/main.c` have no `lstat(path) -> chmod(path)` TOCTOU races (use fd-based `fchmod`). Current tree has 0 findings |

`clang-format`, `clang-tidy`, Doxygen (0 warnings/errors, `WARN_AS_ERROR=YES`)
and `audit_public_headers.py` are the stable gates. `check.sh --quick` runs
the fast gate set, including `version.sh check`, `check-shebangs.sh`,
`check-adr-refs.sh`, `check_spdx_headers.py`, and `check_ci_policy.py`, and
collects each result in `gates/summary.json` on `ci-fast.yml`.

## Fuzzing

The smoke run and the 30m fuzz run serve different purposes; both are required.

- **Seeded smoke** - `fuzz-smoke` in `ci-deep.yml`. After verifying the Clang
  runtime, it configures `CC=clang meson setup build-fuzz -Dtests=false
  -Dfuzz=true -Dpam=disabled`, tidies the harness sources against
  `build-fuzz/compile_commands.json`, then runs each of the 11 harnesses for 60
  seconds with `-seed=1 -runs=10000 -max_total_time=60 -timeout=10
  -rss_limit_mb=2048 -error_exitcode=1` over a fresh copy of the committed
  seed corpus from
  [`tests/fuzz/corpus/`](../../tests/fuzz/meson.build). `max_len` and the
  authoritative target list come from the `fuzz.yml` matrix and
  `fuzz-targets.json`. A crash, sanitizer report, or leak fails the job;
  crashes are uploaded as `fuzz-crashes-slow`. The harnesses are listed as a
  local example in [fuzzing.md](../testing/fuzzing.md).
- **30m fuzz run** - `fuzz.yml` (manual dispatch on `main` or a `v*` tag). Each
  of the 11 targets gets `-max_total_time=1800` (30m) with `-fork=1 -reload=0
  -timeout=10 -rss_limit_mb=1280 -max_len="$max_len" -close_fd_mask=3
  -print_final_stats=1 -error_exitcode=1 -ignore_ooms=0 -ignore_timeouts=0`,
  plus a `timeout --signal=INT --kill-after=60s 2100` backstop and a
  `timeout-minutes: 45` job timeout.
  The matrix uses `max-parallel: 4` to stay within the runner's local disk.
  `ulimit -c 0` prevents core dumps from filling the disk.
  `UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1` and
  `LSAN_OPTIONS=exitcode=1:print_suppressions=0` make reports fatal.

**Corpus lifecycle.** Before each 30m fuzz run the job starts from clean
`/tmp/sessd-fuzz-<target>`, `/tmp/sessd-fuzz-artifacts/<target>` and
`/tmp/sessd-fuzz-quarantine/<target>` directories. With `GH_TOKEN`
(`${{ github.token }}`) and the `gh` CLI it downloads the most recent completed
fuzz run's `fuzz-corpus-<target>` artifact; a failed run still uploaded its
grown corpus because that step is `if: always()`. Files named `crash-*`,
`oom-*`, `timeout-*`, or `leak-*` are moved into the quarantine directory
instead of being merged. The remaining units are merged with `-merge=1` into
the writable run corpus together with the committed seed. Each run uploads the
grown corpus via `actions/upload-artifact` (`if: always()`, 14-day retention)
and the crash/quarantine directory (`if: failure()`, 90-day retention).

**Crash -> seed -> regression.** A minimized crash artifact is committed under
`tests/fuzz/corpus/<target>/` and paired with a regression test where possible.
The harness must terminate cleanly: a timeout or OOM is a failure, not a skip.
Quarantined failure units are never replayed as new findings - they are only
uploaded for triage. Every harness is registered in `tests/fuzz/meson.build`
and present in both workflows; the `fuzz.yml` matrix `include` and its
`fuzz-targets.json` manifest are the authoritative source for the target list
and per-target `max_len`.

**Fuzz reports.** The `fuzz` job writes `fuzz-targets.json` (target, `max_len`,
corpus and quarantine paths) on every matrix leg. The smoke job writes one
`fuzz-smoke/<target>.json` per target (`rc`, `crashes_found`, `max_len`)
uploaded as `fuzz-smoke-results-slow`, so the exact target list and their
limits are inspectable without reading the log.

See [fuzzing.md](../testing/fuzzing.md) for local build and run commands.

## JSON artifacts

Beyond the human-readable logs, every workflow emits JSON artifacts so CI
results can be checked or reproduced locally without scraping text output.
The per-run reports below are uploaded from the jobs that produce them:
the `fuzz.yml` manifest publishes the 11 fuzz targets and their `max_len`
values.

| Artifact | Producing job | Contents |
| :--- | :--- | :--- |
| `gates/summary.json` (+ `gates/<name>.json`) | `ci-fast.yml` `gates` | One row per blocking gate (`gate`, `rc`, `ok`); the single aggregate of `gates.log` |
| `runner-info.json` | `ci-deep.yml` `audit-enabled`, `sanitizers`, `tsan`, `valgrind` | `job`, `runner_os`, `runner_arch`, `labels` (see [Runner telemetry artifacts](#runner-telemetry-artifacts)) |
| `coverage-meta.json` | `ci-deep.yml` `coverage` | Line/branch %, `ratchet_ok`, `mutation_score_or_null`, `redacted: true` |
| `coverage-skip-guard.json` | `ci-deep.yml` `coverage` | `unexpected_skips`, `ok` - rejects root/systemd/env-gated SKIPs outside the allowlist |
| `mutation-score.json` | `ci-deep.yml` `coverage` (manual dispatch) | `event`, `rc`, `score`, `killed`/`total`, raw results |
| `performance-result.json` | `ci-deep.yml` `performance` | `test`, `result`, `avg_ms`, `p99_ms`, `ok` |
| `pam-latency.json` | `ci-deep.yml` `pam-latency` | Reserved for Alpine/musl latency evidence; the `ubuntu-latest` job fails closed because `pam_rootful_alpine.sh` requires BusyBox/musl |
| `containerized-result.json` | `ci-deep.yml` `containerized-sessd` | `pid_host`, `network_host`, `private_pid_warning`, `ok` |
| `mac-result.json` | `ci-deep.yml` `sandbox-mac` | `mac`, `enforced`, `tests_ok`, `ok` |
| `fuzz-targets.json` | `fuzz.yml` `fuzz` | Target list with `max_len`, `corpus_path`, `quarantine_path` |
| `fuzz-smoke/<target>.json` | `ci-deep.yml` `fuzz-smoke` | Per-target `rc`, `crashes_found`, `max_len` (uploaded as `fuzz-smoke-results-slow`) |
| `distro-manifest.json` | `ci-deep.yml` `matrix-manifest` | Authoritative list of native aarch64 and musl container targets (see the `matrix-manifest` job) |
| `release-manifest.json` | `release.yml` `tarball` | Version, tarball path, SHA-256, licensing files checked, `checksum_valid` |
| `verify-result.json` | `release.yml` `verify-tarball` | `ok` plus copyright/license checks of the unpacked tarball |
| `ci-gate.json` | `release.yml` `ci-gate` | Ref, SHA, `ci_fast`, `ci_deep`, `fuzz` verdicts; publish requires `success` on all three |
| `publish-gate.json` | `release.yml` `publish` | Ref, tag, `trusted`, `ok` - the trusted-ref/anti-overwrite verdict |
| `docs-links.json` | `docs.yml` `docs` | Checked-link count and broken-link list |
| `license-audit.json` | `docs.yml` `docs` | Required files, SPDX presence, legacy-`LICENSE` absence, `passed` |

`docs.yml` also emits `doxygen-audit.json` and `public-headers-audit.json`, and
`ci-fast.yml` uploads the non-blocking reports (`rot-gate.json`,
`lcov-exclusions.json`, `nolint.json`) under `debt-gates`. Every report is
uploaded with `if: always()` where a failure verdict still needs to be
inspectable.

## Branch protection

- **`CI - fast summary` is the required check.** It is the `summary` job in
  `ci-fast.yml`, gated by `if: ${{ !cancelled() }}` and `needs: [gates,
  build-test, pam-docs-gate]`. It fails unless all three upstream results are
  `success`, so one aggregated check gives stable branch-protection
  configuration even though `build-test` is a hyphenated job id (accessed with
  bracket notation: `needs['build-test'].result`).
- The `pam-docs-gate` job treats `libpam` as mandatory. It runs
  `pam_docs_no_die.sh`, builds with `-Dpam=enabled`, runs `pam-authfail-stack`,
  and parses `testlog.json` to reject a `SKIP` (exit 77) or a missing result -
  Meson otherwise reports exit 77 as SKIP and still exits 0.
- [`CODEOWNERS`](../../.github/CODEOWNERS) has a catch-all rule and assigns
  `@bakshansky` to core build/packaging/workflow/source/doc paths.

## Coverage notes

All required checks run in GitHub Actions. Every privileged check uses
`sudo -n` on a disposable GitHub-hosted VM; there is no persistent runner
host with elevated privileges.

| Check | Workflow job | Runner | Why it needs privileges |
| :--- | :--- | :--- | :--- |
| **sandbox / MAC** | `sandbox-mac` (`ci-deep.yml`) | `ubuntu-latest` | Enforcing AppArmor via `sudo -n systemctl enable --now apparmor.service` plus `tests/integration/systemd_sandbox_vm.sh` and `mac_test_vm.sh`; SELinux Enforcing requires a custom boot cmdline and is not exercised in CI |
| **performance** | `performance` (`ci-deep.yml`) | `ubuntu-latest` | 1M-session fixture measuring query latency, startup, migration and RSS; `sudo -n` on a disposable VM |
| **load** | `load-throughput` in `performance` | `ubuntu-latest` | 1 writer + 10 readers with avg/p99 budgets; gated by `SESSD_LOAD_TEST=1` and `sudo -n` |
| **pam-latency** | `pam-latency` (`ci-deep.yml`) | `ubuntu-latest` | Alpine/musl-only PAM latency lane (`pam_rootful_alpine.sh`); fails closed on `ubuntu-latest` rather than recording a silent pass; move to an Alpine/musl runner to collect p50/p99 |
| **containerized** | `containerized-sessd` (`ci-deep.yml`) | `ubuntu-latest` | Rootful Podman with `--pid=host --network=host` via `sudo -n` |
| **systemd privileges** | `live-systemd-vm` (`ci-deep.yml`) | `ubuntu-latest` | Exact capability-mask check via `sudo -n` on real systemd PID 1; the `rootful` job without PID 1 intentionally excludes it from its anti-SKIP list |

### Remaining work

1. **Keep non-blocking checks honest.** `rot-gate`, `lcov-exclusions` and
   `nolint` report into `debt-gates` without failing the build; their findings
   name the exact file and line so they can be fixed directly. Promote one to a
   blocking gate only when its baseline is clean.
2. **Keep the fuzz surface complete.** Every harness is registered in
   `tests/fuzz/meson.build` and runs in both the smoke loop and the 30m fuzz
   matrix. Committed seed corpora live in
   [`tests/fuzz/corpus/`](../../tests/fuzz/meson.build), one directory per
   target; the target list and `max_len` come from `fuzz-targets.json` and the
   `fuzz.yml` matrix. Any future target must be added to that matrix
   `include`, `fuzz-targets.json`, and the smoke loop with matching `max_len`.
3. **Keep the single required check.** New lanes should report into or be
   added to the `summary` aggregation, not create extra branch-protection
   rules. Each non-cancelling workflow keeps its own concurrency group so
   manual dispatch runs are not cut short.

## Local equivalents

Configure, build, and test with the commands in
[build.md](../development/build.md#configure-and-build) and
[Test](../development/build.md#test), then run the local check modes:

```sh
bash tools/dev/check.sh --quick
bash tools/dev/check.sh --ci
```

A sanitizer report, leak, crash, fuzz finding, failing golden, musl/systemd
test failure, AppArmor denial, or performance budget regression fails the job.
A test that cannot run in its environment prints an explicit `SKIP` with a
reason; a skip is never converted into a silent pass.
