<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# Building

## Dependencies

Required:

- Meson 0.61 or newer;
- Ninja;
- a C11 compiler (GCC or Clang) with POSIX.1-2008;
- `pkg-config`;
- SQLite 3.37 or newer;
- jansson 2.13 or newer.

Optional:

- PAM headers and library for `pam_sessd.so`;
- libsystemd with `sd_session_get_username`, `sd_session_get_leader`, and
  `sd_session_get_start_time` for systemd-logind live state;
- libaudit for Linux audit records;
- Python 3 for the Python unit tests;
- Clang for fuzzing and `clang-tidy`.

Meson checks the build floor; a missing required dependency stops
configuration with error.

## Configure and build

```sh
meson setup build
ninja -C build
```

Useful options:

| Option | Values | Default | Meaning |
| :--- | :--- | :--- | :--- |
| `systemd` | `auto`, `enabled`, `disabled` | `auto` | build logind support when libsystemd is usable |
| `pam` | `auto`, `enabled`, `disabled` | `auto` | build `pam_sessd.so` when PAM is available |
| `shadow` | `auto`, `enabled`, `disabled` | `auto` | build the legacy wtmp/btmp writer |
| `audit` | `auto`, `enabled`, `disabled` | `auto` | send Linux audit records when libaudit exists |
| `tests` | boolean | `true` | build unit and integration tests |
| `fuzz` | boolean | `false` | build libFuzzer harnesses (PAM is auto-disabled in fuzz builds) |
| `pamdir` | string | empty | PAM module install directory |

Examples:

```sh
meson setup build -Dsystemd=disabled -Dpam=enabled
meson setup build-min -Dsystemd=disabled -Dpam=disabled -Dtests=false
meson setup build-san -Db_sanitize=address,undefined -Db_lundef=false
```

## Test

```sh
meson test -C build --print-errorlogs
meson test -C build --suite unit
meson test -C build --suite integration
```

A default build registers 48 tests: 22 `unit`, 1 `unit-heavy`, and 25
`integration`. See [../testing/unit-integration.md](../testing/unit-integration.md).

## Sanitizers

```sh
meson setup build-san -Db_sanitize=address,undefined -Db_lundef=false
ninja -C build-san
meson test -C build-san --print-errorlogs

meson setup build-tsan -Db_sanitize=thread -Db_lundef=false
ninja -C build-tsan
meson test -C build-tsan --print-errorlogs
```

`b_lundef=false` keeps Clang from dropping the sanitizer runtime from test
links. TSan disables FORTIFY; see [tsan-fortify.md](tsan-fortify.md).

## Fuzzing

```sh
CC=clang meson setup build-fuzz -Dtests=false -Dfuzz=true
ninja -C build-fuzz
```

`-Dfuzz=true` requires Clang. When PAM is left at its default (`auto`) the
build auto-disables the PAM module because a shared object cannot carry the
sanitizer runtime; `-Dpam=enabled` with `-Dfuzz=true` is rejected.

See [../testing/fuzzing.md](../testing/fuzzing.md).

## Distribution tarball

```sh
tools/dev/make-dist.sh build-dist
```

The tarball is `build-dist/sessd-0.1.0.tar.gz` with a `.sha256sum` sidecar.
The helper exports the committed tree, normalizes ownership and mtimes, and
uses `gzip -n`, so the release artifact are byte-reproducible. `meson dist`
remains useful for local smoke checks, but its tar headers carry the current
directory mtime.

## Install from source

```sh
sudo meson install -C build
```

The default prefix is Meson's `/usr/local`. To install into `/usr` instead,
configure with `meson setup build --prefix=/usr` (as the distribution packages
do). `DESTDIR` is supported for staging:

```sh
DESTDIR=/tmp/stage meson install -C build --no-rebuild
```

A source install creates the unit, tmpfiles, sysusers, man pages, binaries, and
`/etc/sessd/sessd.conf.example`. It does not install the active
`/etc/sessd/sessd.conf`; the packaging rules install that file. A source
install also does not create the `sessd` account; use the distribution package
or `systemd-sysusers`/`useradd` as described in
[../operations/service.md](../operations/service.md).

## Cross-build

```sh
meson setup build-aarch64 \
    --cross-file contrib/cross/aarch64.ini \
    -Dtests=true
meson compile -C build-aarch64
```

See [../testing/aarch64.md](../testing/aarch64.md).
