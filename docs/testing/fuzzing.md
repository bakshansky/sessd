<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Fuzzing

The libFuzzer harnesses live in `tests/fuzz/`. The authoritative target list and
per-target `max_len` are defined in [ci.md#fuzzing](../development/ci.md#fuzzing).

## Build and run locally

Build and test commands are covered in [build.md](../development/build.md)
(section [Fuzzing](../development/build.md#fuzzing)) and in
[contributing.md](../development/contributing.md#fuzzing). The fuzz build uses
Clang with libFuzzer support; the instrumented archives use
`-fsanitize=fuzzer-no-link,address` and each harness adds `-fsanitize=fuzzer`
at link time. A shared object cannot carry the sanitizer runtime, so a fuzz
build disables the PAM module unless PAM is explicitly enabled, a combination
rejected at configure time. `fuzz_spool`, `fuzz_spool_replay`, and `fuzz_pam`
compile the spool parser directly into the harness.

On Debian, install the matching `libclang-rt-<major>-dev` package when a
link probe with `clang -fsanitize=fuzzer,address` fails (clang resolves the
versioned runtime name itself, so `clang -print-file-name=libclang_rt.asan.a`
is not a reliable check on clang 19+). The harnesses
inherit LeakSanitizer from AddressSanitizer; `-error_exitcode=1` makes any
report fail the process. Pass a writable copy of the corpus for long runs so
new units do not modify the checkout.

## CI

- **Smoke (`fuzz-smoke` job in `.github/workflows/ci-deep.yml`):** the workflow
  triggers only on manual `workflow_dispatch`; there is no `push`, `schedule`,
  tag or pull-request trigger. The job runs on `ubuntu-latest`, configures with
  `CC=clang meson setup build-fuzz -Dtests=false -Dfuzz=true -Dpam=disabled`,
  builds, runs `clang-tidy -p build-fuzz` over the harness sources (the main
  build's compilation database does not contain them), then wraps each of the
  11 harnesses in `timeout 75` with `-max_total_time=60` and a fresh copy of the
  committed seed corpus. Per-target `max_len` values come from the workflow
  loop. A crash, sanitizer report, or leak fails the job; the per-target JSON
  results are uploaded as `fuzz-smoke-results-slow`.
- **30m fuzz run (`.github/workflows/fuzz.yml`):** manual
  `workflow_dispatch` on `main` only, no schedule. The 11-target matrix runs on
  `ubuntu-latest` with `max-parallel: 4`, a 45-minute job timeout, and
  `-max_total_time=1800` (30m) per target with a per-target `max_len` from the
  matrix. The corpus is restored from the most recent completed run with
  `gh run download` (quarantining `crash-*`, `oom-*`, `timeout-*`, and `leak-*`
  units before merging with the committed seed), and the grown corpus is
  uploaded via `actions/upload-artifact` on every run (`if: always()`, 14-day
  retention) so coverage gains survive runner recycling; the crash and
  quarantine directory is uploaded on failure (`if: failure()`, 90-day
  retention). There is no `systemd-run` resource cage and no shared host disk
  requirement.

For the exact smoke, 30m fuzz, corpus-lifecycle, and crash-to-seed-to-regression
steps, see the [Fuzzing section of ci.md](../development/ci.md#fuzzing).

## What is not fuzzed

Jansson, SQLite, and libc parsers are external dependencies. The project fuzzes
its validation and dispatch layers, not the dependencies. The harnesses cap
input at 1 MiB for wtmp, spool, and config, and at `SESSD_MAX_MESSAGE_SIZE` for
Varlink frames. An oversized input is dropped before the parser runs.
