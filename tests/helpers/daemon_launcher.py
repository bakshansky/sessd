#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Shared launcher for sessd in integration tests.

Returns the argv prefix that starts the daemon with NoNewPrivs=1 and an
empty effective capability set, and drops to the unprivileged sessd user
under rootful test runners. Mirrors tests/helpers/daemon_launcher.sh.
"""

import os
import shutil
import subprocess

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LAUNCHER = os.path.join(ROOT, "tests", "helpers", "daemon_launcher.sh")


def daemon_argv(argv, config_path=None):
    """Wrap a daemon argv with the zero-capability test launcher."""
    if os.geteuid() == 0:
        return ["/bin/bash", LAUNCHER] + list(argv)
    if open("/proc/self/status", encoding="utf-8").read().split("NoNewPrivs:")[1].splitlines()[0].strip() != "1":
        setpriv = shutil.which("setpriv")
        if setpriv:
            return [setpriv, "--inh-caps=-all", "--no-new-privs"] + list(argv)
        capsh = shutil.which("capsh")
        if capsh:
            return [capsh, "--caps=", "--no-new-privs", "--", "-c", 'exec "$@"', "sh"] + list(argv)
    return list(argv)
