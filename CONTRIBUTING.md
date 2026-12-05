<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Contributing to sessd

The full contribution guide is
[docs/development/contributing.md](docs/development/contributing.md). The
code-level conventions lives in
[docs/development/coding-style.md](docs/development/coding-style.md).

Before a commit:

```sh
meson setup build
ninja -C build
meson test -C build --print-errorlogs
pre-commit run --all-files
```

Use Conventional Commits with the scopes listed in the contribution guide.
Commit titles are lowercase, imperative, and contain no period; put version
numbers in the body instead.

Architectural changes need an ADR under [docs/adr/](docs/adr/). Changes to
protocol, storage, authorization, or packaging need matching docs and tests.
