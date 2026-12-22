<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# 0003. Licensing

## Context

The project contains a daemon, a PAM module, command-line clients, internal
modules compiled into those binaries, documentation, and test tooling. There is
no public shared library and no API that third-party applications link against;
all IPC goes through UNIX socket.

An LGPL split for "internal modules" would not create a real library boundary:
the modules are compiled into the binaries. It would add header and packaging
complexity without changing the effective license.

A single permissive license was also considered. MIT alone maximizes reuse but
carries no explicit patent grant. Apache-2.0 alone carries a patent grant and
patent retaliation, but is a much longer license and is incompatible with
GPL-2.0-only downstream combinations.

## Decision

All source code, headers, scripts, configuration examples, and man pages are
dual-licensed under **MIT OR Apache-2.0**. Users may choose either license at
their option. Every source file carries:

```text
SPDX-License-Identifier: MIT OR Apache-2.0
```

The full texts are in `LICENSE-MIT` and `LICENSE-APACHE`. A `NOTICE` file records
the copyright attribution and the dual-license choice. The contributor name in
`NOTICE` is frozen as Roman Bakshansky. There is no `LICENSE` file, and no
license text is generated at build time: a generated copy could drift away from
the reviewed one. Documentation uses the same dual license; no separate
documentation license is introduced. Separate files let SPDX scanners and
downstream packagers match each `MIT` / `Apache-2.0` identifier to its own text.

Contributions are accepted under the same dual license unless a contributor
explicitly states otherwise.

## Consequences

There is one license pair and one rule for contributors. Distributors do not
need an LGPL boundary, linking exception, or per-directory license matrix.
Downstreams that need permissive relicensing choose MIT; downstreams that want
an explicit patent grant choose Apache-2.0. Third-party dependencies (SQLite,
jansson, Linux-PAM, libsystemd, libc) remain under their own licenses and are
not relicensed by this decision.
