#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Fixed root-owned entrypoint for the musl build+test container (alpine:3.22).
# Installed by ops/runners/roles/systemd-vm.sh into /opt/sessd, never sourced
# from the git checkout. Builds and tests the staged /src snapshot under musl.

set -euo pipefail

apk add --no-cache meson ninja gcc musl-dev linux-headers sqlite-dev jansson-dev audit-dev linux-pam-dev libcap bash

cp -a /src /tmp/sessd-src
cd /tmp/sessd-src
rm -rf build build-verify build-fuzz build-cov
meson setup build -Dtests=true
ninja -C build
# --no-rebuild avoids REGENERATE_BUILD on the copied source tree (the build
# directory is generated here, so no regeneration is needed).
meson test -C build --no-rebuild --print-errorlogs

mkdir -p /out
cp -f build/meson-logs/testlog.json /out/testlog.json
cp -f build/meson-logs/testlog.txt /out/testlog.txt
