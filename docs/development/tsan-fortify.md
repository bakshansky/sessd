<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# TSan, FORTIFY, and the poll() signal stall

Read this before changing sanitizer flags or the daemon event loop. It records
a debugging trap that cost one full pipeline cycle.

## Symptom

Under `-Db_sanitize=thread`, `SIGTERM` did not stop the daemon. The process
stayed in `poll()` forever, `g_shutdown_requested` remained 0, and the signal
pipe stayed empty. The same code passed under ASan, Valgrind, and normal
builds.

## Root cause

The project builds with `_FORTIFY_SOURCE=3` on glibc 2.34 and newer. glibc's
fortified `poll()` wrapper emits `__poll_chk` instead of calling `poll` when
the compiler knows the `pollfd` array size:

```sh
nm -u build/src/libsessd-daemon.a.p/daemon.c.o | grep poll
# U __poll_chk
```

libtsan intercepts `poll` and `ppoll`, but not the `__*_chk` wrappers:

```sh
nm -D "$(cc -print-file-name=libtsan.so.2)" | grep -E ' (p?poll)$'
# W poll
# W ppoll
```

TSan queues asynchronous signals and flushes them at the next intercepted libc
call. With `__poll_chk`, `poll()` is not an interceptor boundary: the signal is
queued, `poll()` returns `EINTR`, the loop calls it again, and the pending
signal is never processed. Adding a sleep or an extra intercepted call only
moves the flush point; it does not fix the cause.

## Fix

TSan builds disable FORTIFY:

```meson
if get_option('b_sanitize').contains('thread')
  fortify_level = 0
endif
```

Release/optimized builds keep fortify at level 3 (glibc 2.34+) or 2 (musl and
older glibc); debug builds use 0 because FORTIFY requires optimization. TSan
detects races; ASan/UBSan, Valgrind, and release builds exercise FORTIFY. Do not
"fix" a TSan stall by adding sleeps or by excluding the event loop from TSan.

## Reproduce and verify

```sh
# Does this object call the interceptable symbol?
nm -u build/src/libsessd-daemon.a.p/daemon.c.o | grep poll

# Does libtsan intercept it?
nm -D "$(cc -print-file-name=libtsan.so.2)" | grep -E ' (p?poll)$'

# What does the executable bind?
LD_DEBUG=bindings ./build-tsan/tests/unit/test-daemon-run 2>&1 |
    grep "symbol `poll'"
```

If the object references `__poll_chk` and libtsan has no matching interceptor,
the signal path is broken under TSan regardless of how long the test waits.

See [build.md](build.md) for sanitizer setup.
