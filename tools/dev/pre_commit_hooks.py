#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Local whitespace and end-of-file hooks for pre-commit.

pre-commit invokes the hook with a mode and a list of staged file paths.  The
implementation is intentionally dependency-free so the hooks work in a minimal
checkout before the Meson build exists (a fresh clone should not need a
configured build just to commit file).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path


def _read_text(path: Path) -> bytes | None:
    data = path.read_bytes()
    # A NUL byte means binary (image, object file); rewriting it as text would
    # corrupt it, so skip such files completely.
    if b"\0" in data:
        return None
    return data


def _fix_trailing_whitespace(path: Path) -> bool:
    data = _read_text(path)
    if data is None:
        return False

    lines = data.split(b"\n")
    fixed = [line.rstrip(b" \t") for line in lines]
    new_data = b"\n".join(fixed)
    if new_data == data:
        return False

    path.write_bytes(new_data)
    return True


def _fix_end_of_file(path: Path) -> bool:
    data = _read_text(path)
    if data is None or not data:
        return False

    stripped = data.rstrip(b"\n")
    # An all-newline file is emptied instead of getting one newline, otherwise
    # running the hook twice keeps producing changes and never settles.
    new_data = stripped + b"\n" if stripped else b""
    if new_data == data:
        return False

    path.write_bytes(new_data)
    return True


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("trailing-whitespace", "end-of-file-fixer"))
    parser.add_argument("files", nargs="*")
    args = parser.parse_args(argv)

    fixer = (
        _fix_trailing_whitespace
        if args.mode == "trailing-whitespace"
        else _fix_end_of_file
    )

    changed = False
    for name in args.files:
        path = Path(name)
        # pre-commit may pass a path that was deleted in the same commit.
        if not path.is_file():
            continue
        if fixer(path):
            print(f"{args.mode}: fixed {path}")
            changed = True

    return 1 if changed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
