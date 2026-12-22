#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Fail if any tracked .c/.h/.py/.sh lacks the dual-license SPDX headers
in its first 8 lines: SPDX-FileCopyrightText and SPDX-License-Identifier.

--json emits a machine report. Exit 1 on any finding.
"""

import argparse
import json
import subprocess
import sys

COPYRIGHT = "SPDX-FileCopyrightText: 2026 Roman Bakshansky"
LICENSE = "SPDX-License-Identifier: MIT OR Apache-2.0"
HEADER_LINES = 8
EXTS = (".c", ".h", ".py", ".sh")


def tracked_sources(root):
    out = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"],
        check=True, capture_output=True, text=True,
    ).stdout
    files = []
    for raw in out.split("\0"):
        if not raw:
            continue
        if raw.endswith(EXTS):
            files.append(raw)
    return files


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".", help="repository root")
    parser.add_argument("--json", action="store_true", help="emit JSON report")
    args = parser.parse_args(argv)

    root = args.root
    files = tracked_sources(root)
    findings = []
    for rel in files:
        path = root.rstrip("/") + "/" + rel
        try:
            with open(path, encoding="utf-8", errors="replace") as stream:
                header = "".join(stream.readline() for _ in range(HEADER_LINES))
        except OSError as exc:
            findings.append({"file": rel, "missing": ["unreadable: %s" % exc]})
            continue
        missing = []
        if COPYRIGHT not in header:
            missing.append("copyright")
        if LICENSE not in header:
            missing.append("license")
        if missing:
            findings.append({"file": rel, "missing": missing})

    report = {
        "tool": "check_spdx_headers",
        "checked": len(files),
        "findings": findings,
        "ok": not findings,
    }
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print("SPDX headers: checked=%d findings=%d" % (len(files), len(findings)))
        for item in findings:
            print("%s: missing %s" % (item["file"], ", ".join(item["missing"])))
    return 0 if not findings else 1


if __name__ == "__main__":
    sys.exit(main())
