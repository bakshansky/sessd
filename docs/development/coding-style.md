<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Coding style

This is the code-level companion to [contributing.md](contributing.md). Workflow,
commit messages, and review rules stay there; this file covers how the C code
is written.

## Language and portability

- C11 with POSIX.1-2008. Meson defines `_GNU_SOURCE` for every C target in
  `meson.build`, so feature-test macros are not scattered across source files.
  The daemon and PAM targets add further target-specific `c_args`.
- Build on glibc (Debian 13+) and musl (Alpine 3.22+). `_GNU_SOURCE` subsumes
  `_POSIX_C_SOURCE=200809L` and `_DEFAULT_SOURCE` on both libc implementations.
- No compiler-specific code outside the existing `SESSD_PRINTF_FORMAT`,
  `SESSD_MAYBE_UNUSED`, `SESSD_PAM_EXPORT`, and `_Static_assert` uses.

## Formatting

`clang-format` is mandatory; the hook runs on every commit. The rules below
mirror `.clang-format` in the repository root, which is authoritative.

| Setting | Rule |
| :--- | :--- |
| `Standard: Auto` | The language standard is inferred by clang-format. |
| `IndentWidth: 8`, `TabWidth: 8`, `UseTab: AlignWithSpaces` | 8-column indent, tab width 8. Spaces are used for indentation; **tabs are used for alignment** (continuation lines, consecutive declarations and struct fields). |
| `ColumnLimit: 100` | Lines wrap at 100 columns. |
| `DerivePointerAlignment: false`, `PointerAlignment: Right` | Pointer star binds to the name: `char *value`. |
| `IndentPPDirectives: AfterHash` | Preprocessor directive keyword goes on the next line after `#`, indented 8 spaces (`#` on its own line, then `include`, `define`). |
| `AlignAfterOpenBracket: Align`, `AlignOperands: Align`, `ContinuationIndentWidth: 8` | Continuation lines align after the opening bracket or operand; fallback continuation indent is 8. |
| `SpaceBeforeParens: ControlStatements` | Space before `(` in `if`, `for`, `while`, `switch`; none for function calls or declarations. |
| `SpaceAfterCStyleCast: false` | No space after a C-style cast: `(int)value`. |
| `MaxEmptyLinesToKeep: 1` | At most one consecutive blank line. |
| `SortIncludes: false`, `IncludeBlocks: Preserve` | Include order and block grouping are preserved exactly as written; no reordering. |
| `BreakBeforeBraces: Custom` | Function brace on a new line; control, enum, struct, union and `extern` braces on the same line; `} else {`; braces themselves are not indented. Empty function bodies and empty records use split braces. |
| `AllowShortFunctionsOnASingleLine: None`, `AllowShortIfStatementsOnASingleLine: Never`, `AllowShortLoopsOnASingleLine: false`, `AllowShortCaseLabelsOnASingleLine: false` | No single-line function/if/loop bodies or case labels. |
| `BinPackArguments: true`, `BinPackParameters: true` | Pack as many call arguments and parameters per line as fit. |
| `AlwaysBreakAfterDefinitionReturnType: All`, `AlwaysBreakAfterReturnType: AllDefinitions` | Return type on its own line before a function definition. |
| `AlignConsecutiveDeclarations: true`, `AlignTrailingComments: true` | Align consecutive declarations and trailing comments. |
| `BreakBeforeBinaryOperators: None` | Wrap after a binary operator, not before. |
| `Cpp11BracedListStyle: false` | Spaces inside braced lists: `{ 1, 2 }`. |
| `IndentCaseLabels: false` | `case` labels align with `switch`. |
| `IndentGotoLabels: false` | `goto` labels start at column 1. |
| `ReflowComments: false` | Comments are not rewrapped. |

Keep the SPDX header first.

## Line wrapping

Wrap prose and Markdown at 100 columns, matching the C `ColumnLimit`. Do not
break fixed-template code blocks or Markdown table rows; use `<br>` inside
table cells when a row would otherwise exceed the limit. Keep ASCII-only text
and LF endings.

## Naming

| Kind | Convention | Example |
| :--- | :--- | :--- |
| Public function | `sessd_<module>_<verb>` | `sessd_db_event_insert` |
| Internal function | short `snake_case` verb phrase, `static` | `map_write_error` |
| Type | `struct sessd_<name>` or `_t` for value types | `struct sessd_event_t` |
| Enum | `enum sessd_<name>` with `SESSD_<NAME>_<VALUE>` | `SESSD_EXIT_OK` |
| Macro / constant | `UPPER_SNAKE_CASE` with a `SESSD_` prefix | `SESSD_MAX_MESSAGE_SIZE` |
| Local | short `snake_case` (`rc`, `index`, `count`) | -- |

`UPPER_SNAKE_CASE` is reserved for macros and enum values; functions and
variables use `snake_case`. Do not add a `sessd_` prefix to a static helper; the
prefix marks the module boundary.

## Source headers

Every source and header file starts with the copyright attribution and the
dual-license SPDX identifiers:

```c
/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */
```

Use `MIT OR Apache-2.0`, never GPL or LGPL. Markdown files use the same two
lines as HTML comments.

## Types and ownership

- Opaque handles are forward-declared in the header and defined in the `.c`
  file (`struct sessd_db`).
- Value structs that cross a module boundary are defined in the header and own
  their fixed buffers.
- Every pointer parameter is either borrowed for the call or transferred. Say
  which in the Doxygen block. A transferred pointer is freed by a named
  `_free`/`_destroy` function.
- Fixed buffers are NUL-terminated. Empty means absent; do not use NULL for a
  value field after it has been copied.
- Never return a pointer to a stack object. Never return an interior pointer
  that the caller cannot free correctly.

## Error handling

- Fallible functions return `int`: `0` on success, a negative errno on failure.
- Do not use `bool` for fallible operations. `bool` is only for predicates.
- Preserve the first error; cleanup is best-effort.
- `errno` is read immediately after the failing call and converted to
  `-errno`; do not rely on it after `close()` or another syscall.
- Special result ranges must be documented. `sessd_db_quick_check*` returns
  `1` for corruption, `0` for healthy, and a negative errno for a failed check.
- Public write failures return `-EIO` plus a degraded reason that is consumed by
  the session layer.

## Memory

- No `alloca`, VLAs, `strcpy`, `strcat`, `sprintf`, `gets`, or `scanf`.
- Internal strings use `sessd_strlcpy()`. It returns `-EINVAL` instead of
  truncating, and leaves the destination untouched on error.
- The copy helpers in `include/sessd/util_string.h` are chosen by contract:
  `sessd_strlcpy()` rejects truncation, `sessd_copy_fixed()` truncates and
  NUL-pads legacy fields, `sessd_copy_truncate()` truncates display strings,
  `sessd_copy_slice()` copies a length-bounded slice, and
  `sessd_strdup_or_null()` makes an owned copy. Only `sessd_copy_fixed()` and
  `sessd_copy_truncate()` are allowed to truncate.
- `sessd_copy_fixed()` is only for offline external legacy format decoders and
  importers (`sessd-wtmp`), never for the runtime daemon. It truncates and
  NUL-pads; the caller logs a warning because the format cannot represent the
  full value.
- Check every allocation. `-ENOMEM` is a normal error path.
- Free in reverse order of acquisition. Prefer one cleanup label in long
  functions.
- Tests may assume allocation succeeds only when the allocation is part of the
  fixture; production code may not.

## Comments and Doxygen

Public declarations use Doxygen:

```c
/**
 * sessd_db_event_insert() - insert one event row.
 * @param db open database handle.
 * @param event borrowed event fields.
 * @return 0 on success, negative errno on failure.
 */
```

- Explain why, not what. A comment that repeats the code is just noise.
- Document ownership, lifetime, nullability, concurrency, and units. `_us` is
  microseconds, `_ms` milliseconds.
- Ordinary `/* ... */` comments explain invariants, trade-offs, and protocol
  details. `//` is used only for a scoped `NOLINTNEXTLINE` with a reason.
- No `TODO`/`FIXME` without an issue reference. Commented-out code is not
  committed.
- If behavior changes, update the comment in the same commit. A pre-commit hook
  and CI run `audit_public_headers.py`; CI also runs `doxygen Doxyfile` with
  warnings as errors.

## Logging

- Daemon code uses `sessd_log_error/warn/info/debug`. Do not call `printf` or
  `fprintf` outside `src/log.c` and the documented pre-init path in
  `src/main.c`.
- Security events use `sessd_log_security(priority, ...)`, which logs through
  `LOG_AUTH`: permission denied, oversized messages, connection exhaustion,
  degraded write rejection, PAM spooling.
- Do not log passwords, PAM responses, environment variables, or full request
  bodies. UID, method, and error code are enough.

## Threading

The daemon runs in single process and is single-threaded; see
[ADR-0005](../adr/0005-threading.md). Do not add a thread without an ADR and a
shutdown/queue design. Shared mutable state needs a C11 atomic or a documented
single-threaded owner. UUIDv7 uses one 64-bit atomic; PAM may be called from
multiple threads.

## Error messages

- Include the failing operation and the `strerror(-rc)` text.
- Do not include credentials or raw request bodies.
- Security messages go through `LOG_AUTH`; operational messages use
  `LOG_DAEMON`.
- Use the stable lowercase names from `sessd_db_degraded_reason_name()` in
  `Status` and logs.
