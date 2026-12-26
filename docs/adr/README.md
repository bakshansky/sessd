<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Architecture decision records

Decisions for `sessd` 0.1.0. Each record states the context, the chosen design,
and its consequences. No status labels are used: the records describe the
current system, so a reader doesn't have to guess what 'superseded' means.

| ADR | Decision |
| :--- | :--- |
| [0001](0001-storage-and-session-model.md) | SQLite storage, session state machine, and read model |
| [0002](0002-varlink-transport.md) | Varlink-compatible subset over a UNIX socket |
| [0003](0003-licensing.md) | MIT OR Apache-2.0 |
| [0004](0004-json.md) | jansson for JSON |
| [0005](0005-threading.md) | Single-threaded poll loop with synchronous writes |
| [0006](0006-authorization.md) | Socket authorization and zero-capability model |
| [0007](0007-core-and-config.md) | Core archive boundary and configuration |
| [0008](0008-pam-integration.md) | PAM module, atomic login, and fallback spool |
| [0009](0009-live-state-and-pid.md) | live-state modes, logind merge, pidfd PID monitor |
| [0010](0010-legacy-and-migration.md) | Legacy file import and offline readers |
