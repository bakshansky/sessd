<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# 0002. Varlink transport

## Context

`sessd` needs one local IPC protocol for the PAM module, command-line clients,
and administrative tools. It must work on systemd and non-systemd systems,
require no broker, be inspectable with standard tools, and remain buildable on
musl without libsystemd.

A custom JSON-RPC format would not be Varlink, so naming it Varlink would be
false. The in-tree protocol implements a subset of Varlink: NUL-terminated JSON
frames, introspection, and the standard error envelope. It does not cover every
feature of the reference implementations. Full compatibility is not claimed.

## Decision

Use a Varlink-compatible subset over `SOCK_STREAM` UNIX sockets.

- Frames are NUL-terminated JSON objects. A `\0\n` sequence is not a frame:
  trimming the trailing newline makes the decoder accept a frame that Varlink
  tooling rejects.
- The service interface is `io.sessd`; introspection is
  `org.varlink.service`.
- `GetInfo` returns vendor, product `sessd`, package `version`, `api_version`
  (protocol version, currently 1), URL, and the supported interfaces.
- `GetInterfaceDescription` returns the exact bytes from
  `docs/protocol.varlink` or `docs/service.varlink`.
- A Meson custom target embeds both IDL files in the daemon. The
  `varlink-introspect` integration test compares the served text byte-for-byte
  with `docs/protocol.varlink` and runs `varlinkctl introspect` for each
  interface (`io.sessd`, `org.varlink.service`) plus `varlinkctl info`.
  `varlinkctl validate-idl` on the docs and `varlinkctl introspect` without an
  interface name are avoided: systemd 255 does not support interface-less
  introspect and its parser rejects inline `#` comments inside interface
  declarations. Full validation of `Return:` types therefore comes from
  `varlinkctl introspect` per interface and the byte-for-byte comparison. A method-name check alone would miss whitespace
  drift; golden clients compare raw bytes.
- Request size is 64 KiB (`SESSD_MAX_MESSAGE_SIZE`). A client that fills the
  receive buffer without a NUL receives `MessageTooLarge` and is closed. An
  unterminated stream otherwise pins the connection.
- Response size is 512 KiB (`SESSD_MAX_RESPONSE_SIZE`) and 5000 rows
  (`SESSD_MAX_RESPONSE_ROWS`). A response over either bound is rejected, not
  truncated, so the client never gets a valid-looking JSON object with history
  missing.
- At most 64 concurrent connections (`SESSD_MAX_CONNECTIONS`) and a 30-second
  idle timeout (`SESSD_CLIENT_IDLE_TIMEOUT_MS`). The cap is a DoS guard, not a
  throughput target; raising it spends more descriptors and memory on idle
  sockets.
- The implementation is in-tree and does not depend on `libvarlink` or
  `sd-varlink`. musl builds stay free of libsystemd, and the protocol can be
  fixed without an external release.
- Method names are fully qualified (`io.sessd.Login`); errors use the
  `io.sessd.Error.*` namespace.
- Authorization is separate; see [0006-authorization.md](0006-authorization.md).

## Consequences

Debugging uses standard Varlink tooling: `varlinkctl` reads the wire format, so
no bespoke decoder is needed per incident. Interface changes are reviewable as
a schema diff, and the served description cannot drift from the checked-in IDL.
The cost is a small in-tree protocol implementation and a conformance suite.

The 64-connection cap bounds descriptor and memory use. The response cap makes
large history queries fail explicitly instead of exhausting the process.
