<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Fuzzing

Four libFuzzer targets cover the project-owned input paths:

| Target | Parser |
| :--- | :--- |
| `fuzz_wtmp` | legacy 384-byte wtmp and btmp records (`src/util_wtmp.c`) |
| `fuzz_spool` | PAM spool JSON (`src/pam/spool.c`) |
| `fuzz_config` | INI configuration (`src/config.c`) |
| `fuzz_varlink` | Varlink JSON and dispatch (`src/varlink/`) |

## Build

`-Dfuzz=true` requires Clang with libFuzzer support. The instrumented archives
use `-fsanitize=fuzzer-no-link,address`; each harness adds `-fsanitize=fuzzer`
at link time. The PAM module is a shared object and cannot carry the sanitizer
runtime, so `-Dfuzz=true` skips it when `-Dpam=auto` (the default). An explicit
`-Dpam=enabled` with `-Dfuzz=true` is rejected at configure time. The spool
parser is compiled directly into `fuzz_spool`, so no PAM module is needed:

```sh
CC=clang meson setup build-fuzz -Dtests=false -Dfuzz=true
ninja -C build-fuzz
```

On Debian, install the matching `libclang-rt-<major>-dev` package when
`clang -print-file-name=libclang_rt.asan.a` does not resolve. The harnesses
inherit LeakSanitizer from AddressSanitizer; `-error_exitcode=1` makes any
report fail the process.

## Run

```sh
for target in fuzz_wtmp fuzz_spool fuzz_config fuzz_varlink; do
  corpus="/tmp/sessd-fuzz-$target"
  rm -rf "$corpus"
  cp -R "tests/fuzz/corpus/$target" "$corpus"
  ./build-fuzz/tests/fuzz/"$target" -max_total_time=60 \
      -timeout=10 -rss_limit_mb=2048 -max_len=65536 -error_exitcode=1 "$corpus"
done
```

Pass a writable copy of the corpus for long runs so new units do not modify the
checkout.

## CI

- **Smoke (`fuzz-smoke` job in `.forgejo/workflows/ci.yml`):** runs on push to
  `main`, on tags, and on pull requests. It configures with `-Dfuzz=true`,
  builds, runs `clang-tidy -p build-fuzz` over the four harness sources (the
  main build's compilation database does not contain them), then wraps each
  harness in `timeout 75` with `-max_total_time=60` and the committed seed
  corpus. A crash, sanitizer report, or leak fails the job.
- **Nightly (`.forgejo/workflows/fuzz-nightly.yml`):** a daily `02:17` schedule
  plus manual dispatch. Each target runs for 8 hours (`-max_total_time=28800`).
  The grown corpus is uploaded on every run (`if: always()`) so coverage gains
  survive runner recycling; the crash artifact directory is uploaded on
  failure (`if: failure()`).

A crashing input is committed under the matching `tests/fuzz/corpus/<target>/`
directory with a regression test where possible. The harness must terminate
cleanly; a timeout or an OOM is a failure, not a skip.

## What is not fuzzed

Jansson, SQLite, and libc parsers are external dependencies. The project fuzzes
its validation and dispatch layers, not the dependencies. The legacy record
parser, spool schema, configuration parser, and Varlink dispatcher form the
project-owned attack surface. The harnesses cap input at 1 MiB for wtmp, spool,
and config, and at `SESSD_MAX_MESSAGE_SIZE` for Varlink frames. A oversized
input is dropped before the parser runs.
