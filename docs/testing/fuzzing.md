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

- **Smoke (`fuzz-smoke` job in `.github/workflows/ci-slow.yml`):** the workflow
  triggers on `push` to `main`, a weekly `schedule` (`43 4 * * 0`), and
  `workflow_dispatch`; tags and pull requests are not triggers. The job
  configures with `-Dfuzz=true`, builds, runs `clang-tidy -p build-fuzz` over
  the harness sources (the main build's compilation database does not contain
  them), then wraps each harness in `timeout 75` with `-max_total_time=60` and
  a fresh copy of the committed seed corpus. Per-target `max_len` values come
  from the workflow loop. A crash, sanitizer report, or leak fails the job.
- **Nightly (`.github/workflows/fuzz-nightly.yml`):** a daily `02:17` schedule
  plus manual dispatch. Each target runs for 8 hours (`-max_total_time=28800`)
  with a per-target `max_len` from the matrix. The grown corpus is uploaded on
  every run (`if: always()`) so coverage gains survive runner recycling; the
  crash artifact directory is uploaded on failure (`if: failure()`).

For the exact smoke, nightly, corpus-lifecycle, and crash-to-seed-to-regression
steps, see the [Fuzzing section of ci.md](../development/ci.md#fuzzing).

## What is not fuzzed

Jansson, SQLite, and libc parsers are external dependencies. The project fuzzes
its validation and dispatch layers, not the dependencies. The harnesses cap
input at 1 MiB for wtmp, spool, and config, and at `SESSD_MAX_MESSAGE_SIZE` for
Varlink frames. An oversized input is dropped before the parser runs.
