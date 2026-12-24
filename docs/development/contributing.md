<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Contributing

## Language

Code, comments, documentation, commit messages, and review discussions use
English.

## Development setup

Install Meson, Ninja, a C11 compiler, `clang-format`, `clang-tidy`, Python 3,
and `pre-commit`. Set up the Python tools and the pre-commit hooks as described
in [tools/dev/README.md](../../tools/dev/README.md#installation).

`gitlint` is commit-message gate. `convco` handles `CHANGELOG.md` and SemVer.

## Local checks

Configure, build, and test with the commands in
[build.md](../development/build.md#configure-and-build) and
[Test](../development/build.md#test), then run the hooks:

```sh
pre-commit run --all-files
```

Heavy checks run in CI: sanitizers, Valgrind, chaos tests, fuzzing, coverage,
distribution packages, VM/live-state, and aarch64. Do not change code covered by
a passing pipeline result.

`clang-tidy` requires `build/compile_commands.json`; run `meson setup build`
before committing C sources.

## Commit messages

Commits follow Conventional Commits:

```text
<type>(<scope>): <subject>

<body>
```

Rules:

- subject starts lowercase, is imperative, has no trailing period, and stays
  within 72 characters;
- one commit holds one logical change; a method and its tests land together;
- the body explains why, not what;
- breaking changes use `!` and a `BREAKING CHANGE:` footer.

Allowed types: `build`, `chore`, `ci`, `docs`, `feat`, `fix`, `perf`,
`refactor`, `revert`, `style`, `test`.

Allowed scopes include: `core`, `log`, `cli`, `daemon`, `db`, `session`,
`varlink`, `live-state`, `pid-monitor`, `shadow`, `pam`, `fallback`, `clients`,
`config`, `tools`, `meson`, `deps`, `packaging`, `ci`, `quality`, `repo`,
`legal`, `tests`, `integration`, `fuzz`, `envs`, `adr`, `docs`, `readme`, `man`,
`arch`, `security`, `migration`, `build`, `install`, `license`, `release`,
`chaos`, `load`, `void`, `gentoo`, `slackware`, `cross`, `abi`, `ai`.

Commit titles cannot end with a period; internal periods are allowed. Put
version numbers in the body.

## Developer Certificate of Origin

Every contribution must be signed off under the Developer Certificate of
Origin 1.1. Add your `Signed-off-by: Name <email>` trailer by committing with
`git commit -s`; this certifies that you have the right to submit the work
under the project's dual license (`MIT OR Apache-2.0`, see `NOTICE`).

```
Developer Certificate of Origin
Version 1.1

Copyright (C) 2004, 2006 The Linux Foundation and its contributors.

Everyone is permitted to copy and distribute verbatim copies of this
license document, but changing it is not allowed.

Developer's Certificate of Origin 1.1

By making a contribution to this project, I certify that:

(a) The contribution was created in whole or in part by me and I
    have the right to submit it under the open source license
    indicated in the file; or

(b) The contribution is based upon previous work that, to the best
    of my knowledge, is covered under an appropriate open source
    license and I have the right under that license to submit that
    work with modifications, whether created in whole or in part
    by me, under the same open source license (unless I am
    permitted to submit under a different license), as indicated
    in the file; or

(c) The contribution was provided directly to me by some other
    person who certified (a), (b) or (c) and I have not modified
    it.

(d) I understand and agree that this project and the contribution
    are public and that a record of the contribution (including all
    personal information I submit with it, including my sign-off) is
    maintained indefinitely and may be redistributed consistent with
    this project or the open source license(s) involved.
```

## Review rules

- A change that affects protocol, storage, authorization, or packaging needs a
  matching documentation update; an architectural change also needs a new ADR
  under `docs/adr/`.
- Security-sensitive changes needs a test that fails before the fix.
- Check glibc and musl availability before adding a dependency.
- Do not edit generated build output.
- Keep the tree green: `ninja -C build`, `meson test -C build`, and
  `pre-commit run --all-files` must pass.

## Fuzzing

Configure and build the fuzz harnesses as in
[build.md](../development/build.md#fuzzing), then run a local example:

```sh
for target in fuzz_wtmp fuzz_spool fuzz_config fuzz_varlink; do
  corpus="/tmp/sessd-fuzz-$target"
  rm -rf "$corpus"
  cp -R "tests/fuzz/corpus/$target" "$corpus"
  ./build-fuzz/tests/fuzz/"$target" -max_total_time=60 "$corpus"
done
```

See [../testing/fuzzing.md](../testing/fuzzing.md).

## Documentation

- [Coding style](coding-style.md)
- [Building](build.md)
- [Release process](release.md)
- [CI](ci.md)
- [Architecture](../architecture.md)
- [Security](../security.md)
