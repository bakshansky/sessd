<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Development tools

Helpers for local checks and the release workflow. `gitlint` gates commit
messages through pre-commit; `convco` handles changelog generation and SemVer.

## Single entry point

`check.sh` runs every quality gate from one place and is the recommended way to
validate a tree before committing or pushing:

```sh
bash tools/dev/check.sh           # same as --full
bash tools/dev/check.sh --quick   # version, shebangs, ADR refs, clang-format
bash tools/dev/check.sh --full    # every gate
```

It configures the Meson build if needed, then runs `meson test`, `clang-format`
(dry-run), `clang-tidy` (via `run-clang-tidy.sh`, plus fuzz units when present in
`build/compile_commands.json`), `doxygen` (warnings are errors),
`audit_public_headers.py`, `version.sh check`, `check-shebangs.sh` and
`check-adr-refs.sh`. Every gate runs even after a failure, so one run shows all
breakage. Failures are collected and reported at the end with a non-zero exit
status. `--quick` keeps only the fast text-based gates: version, shebangs, ADR
refs and clang-format. `pre-commit run` is not called here: the hooks are
covered by the gates above, so a hook can invoke this script without recursion.

## Tool versions

Python requirements use lower bounds; `convco` is pinned by release artifact.

| Tool | Version | Purpose |
| :--- | :--- | :--- |
| `pre-commit` | 4.7.0 (>= 4.0) | Hook runner |
| `gitlint` | 0.19.1 (>= 0.19.1) | Commit-message gate (`.gitlint`) |
| `convco` | 0.7.2 | Changelog and SemVer (`.convco`) |

`gitlint` is the commit-msg gate because it enforces the rules in `.gitlint`: a
required scope, allowed types/scopes, a 72-character header, lowercase subject,
no trailing period and a blank line before the body. `convco check` validates
the Conventional Commits header but does not require a scope or enforce the
subject rules, so it accepts headers that `gitlint` rejects. It is not the sole
gate.

## Installation

Python tools, in a virtual environment (system Python is often "externally
managed" and pip refuses to write into it):

```sh
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r tools/dev/requirements.txt
pre-commit install --hook-type pre-commit --hook-type commit-msg
```

The pre-commit hooks run `clang-format`, `run-clang-tidy.sh` (needs
`build/compile_commands.json`), `audit_public_headers.py`, the local
whitespace/EOF hooks from `pre_commit_hooks.py` and `gitlint` (commit-msg stage).
CI runs the same checks as direct workflow steps instead of invoking
`pre-commit`.

`convco` is a single static binary. Version 0.7.2 is pinned; verify the
published SHA-256 before installing:

```sh
url=https://github.com/convco/convco/releases/download/v0.7.2/convco-v0.7.2-x86_64-unknown-linux-musl.tar.gz
sha256=a34797bb6867d3444cce9466c96d49abea4cecd02cac12dce218b637570fd0d4
curl -fsSL -o /tmp/convco.tar.gz "$url"
echo "$sha256  /tmp/convco.tar.gz" | sha256sum -c -
tar -xzf /tmp/convco.tar.gz -C /tmp
install -m 0755 /tmp/convco-v0.7.2-x86_64-unknown-linux-musl/convco "$HOME/.local/bin/convco"
convco --version
```

For other architectures, use the matching asset from the same release and pin
its published SHA-256.

## Helper scripts

| Script | Purpose |
| :--- | :--- |
| `check.sh [--quick\|--full]` | Single entry point for all local quality gates |
| `audit_public_headers.py` | Public-header completeness/doc gate (pre-commit and CI) |
| `gen_varlink_idl.py protocol.varlink service.varlink OUT` | Embed the `.varlink` sources in a generated header |
| `make-dist.sh [OUTPUT]` | Reproducible source tarball and `.sha256sum` sidecar |
| `run-clang-tidy.sh FILE...` | Tidy C files against `build/compile_commands.json` |
| `pre_commit_hooks.py MODE FILE...` | Whitespace and end-of-file fixers |
| `check-adr-refs.sh` | Verify every `ADR-NNNN` reference has a record |
| `check-shebangs.sh [check\|--fix]` | Verify/normalize script shebangs (`env bash` / `env python3`) |
| `version.sh get product|api|schema` | Print the product version / current beta API and schema values |
| `version.sh check` | Cross-check every tracked duplicate of the product version |

These are local gates; `check.sh` runs both, and neither has a standalone CI job:

```sh
sh tools/dev/check-adr-refs.sh
bash tools/dev/check-shebangs.sh
```

`check-shebangs.sh` scans tracked files: `*.sh` must start with
`#!/usr/bin/env bash`, `*.py` with `#!/usr/bin/env python3`, and any other
script with a shell shebang on line 1 is normalized to `env bash`. It skips non-shell shebangs (e.g. `#!/usr/bin/make -f` in
`packaging/debian/rules`) and heredoc bodies. Pass `--fix` to rewrite line 1
in place; all other bytes, including SPDX lines, are preserved.

`version.sh` owns the version grammar: it parses `version: '...'` from
`meson.build` and exports `SESSD_VERSION`, `SESSD_API_VERSION` and
`SESSD_SCHEMA_VERSION`, and provides the read-only `check` gate.
`make-dist.sh` sources it instead of keeping its own `sed` copy. The project is
in beta: the API (Varlink/PAM) and schema (DB) constants are informational
current values read from the code. They may change with the code; `check`
reports them as INFO and never blocks on them:

```sh
tools/dev/version.sh get product   # 0.1.0
tools/dev/version.sh check         # read-only, all duplicates consistent
```

`make-dist.sh` refuses a dirty tree. It uses the root commit timestamp as the
default mtime; `SOURCE_DATE_EPOCH` overrides it. Reproducibility rules, the
artifact layout, and export exclusions are in
[docs/development/release.md](../../docs/development/release.md#build-the-release-artifact).

## CI and releases

CI runs the checks as direct workflow steps (format, tidy, Doxygen and the
public-header audit); it does not invoke `pre-commit` or `gitlint`. `gitlint`
runs locally at the commit-msg stage. `convco` stays local for
changelog generation (`convco changelog`, generated by `convco`, not committed)
and `convco version --bump`. `make-dist.sh` builds the release artifact; see
[docs/development/release.md](../../docs/development/release.md) for release notes.
