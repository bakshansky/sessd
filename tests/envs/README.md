<!-- SPDX-FileCopyrightText: 2026 Roman Bakshansky -->
<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->

# CI environments

Each directory holds a `Containerfile` for one runner role. CI builds them from
`tests/envs/*/Containerfile`; roles such as `debian` and `alpine` select the
images. One image per role keeps the toolchain identical between the build job
and the test job, so a test cannot pass against a compiler different from the
one the build used.

| Directory | Base | Role |
| :--- | :--- | :--- |
| `debian-13` | `debian:13` | rootless build, unit and integration checks |
| `debian-13-root` | `debian:13` | rootful netlink, chaos, load and PAM checks |
| `alpine-3.22` | `alpine:3.22` | musl build and unit/integration checks |

Build locally:

```sh
podman build -t localhost/sessd-debian:13 tests/envs/debian-13
podman build -t localhost/sessd-alpine:3.22 tests/envs/alpine-3.22
```

The images carry the C toolchain, Meson, Ninja, clang-format, clang-tidy, Git,
Node.js, Python 3, pkg-config, and the development headers used by the build and
test jobs. There is no separate `audit-enabled` or VM image: the
`-Daudit=enabled` job reuses `debian`, and VM jobs run on the private systemd VM
described in [CI](../../docs/development/ci.md). A second image for one Meson
flag would drift from the first on the next toolchain update.

The rootful image is built as root and stored in rootful Podman storage. A
rootless build cannot give the container the real systemd and sshd that PAM
integration needs:

```sh
podman build -t localhost/sessd-debian-root:13 tests/envs/debian-13-root
```

`debian-13-root` adds systemd and sshd for systemd-in-container checks and PAM
integration. See [CI](../../docs/development/ci.md).
