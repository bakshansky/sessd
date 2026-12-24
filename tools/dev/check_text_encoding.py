#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Fail-closed gate: tracked text files must be ASCII-only with LF endings.

Binary fixtures (containing NUL bytes) are skipped. Prints machine-checkable
PASS/FAIL lines and a RESULT line; exits 1 on any FAIL.

    python3 tools/dev/check_text_encoding.py [REPO_ROOT]
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if len(sys.argv) > 1:
    ROOT = Path(sys.argv[1]).resolve()


def main():
    try:
        files = subprocess.check_output(
            ["git", "-C", str(ROOT), "ls-files", "-z"]
        ).decode("utf-8", "replace").split("\0")
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"FAIL encoding: cannot list tracked files: {exc}")
        print("RESULT: 0 PASS, 1 FAIL")
        return 1

    scanned = 0
    non_ascii = []
    crlf = []
    for rel in files:
        if not rel:
            continue
        path = ROOT / rel
        if not path.is_file():
            continue
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in data:
            continue
        scanned += 1
        bad = [(i, b) for i, b in enumerate(data, 1) if b > 0x7F]
        if bad:
            non_ascii.append(f"{rel}: byte 0x{bad[0][1]:02x} at offset {bad[0][0]}")
        if b"\r" in data:
            crlf.append(f"{rel}: CR byte")

    if non_ascii:
        print(f"FAIL non-ASCII: {len(non_ascii)} file(s)")
        for item in non_ascii[:40]:
            print(f"    - {item}")
    else:
        print(f"PASS non-ASCII: 0 in {scanned} tracked text files")
    if crlf:
        print(f"FAIL CRLF: {len(crlf)} file(s)")
        for item in crlf[:40]:
            print(f"    - {item}")
    else:
        print(f"PASS CRLF: 0 in {scanned} tracked text files")
    failed = bool(non_ascii or crlf)
    print(f"RESULT: {2 - int(bool(non_ascii)) - int(bool(crlf))} PASS, "
          f"{int(bool(non_ascii)) + int(bool(crlf))} FAIL")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
