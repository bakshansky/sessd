#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Meta-gate against test rot: check golden fixtures, SKIP accounting,
test registration, coverage and --wrap integrity.

The JSON report on stdout has ``failures`` (exit 1), ``warnings`` and
``infos``. Run from any directory; the root is located via git.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

DETECTORS = ("golden-update", "skip-accounting", "test-liveness", "meson-registration", "fixture-coverage", "assert-vitality", "wrap-integrity")

# CI markers a fail-closed golden-update guard must reject. A guard that only
# knows a fixed subset with an equality test (``= 1|true``) can be bypassed with
# ``CI=false``, ``BUILD_ID=...`` or an unrecognised self-hosted runner.
CI_MARKERS = (
    "CI",
    "GITHUB_ACTIONS",
    "GITLAB_CI",
    "FORGEJO_ACTIONS",
    "GITEA_ACTIONS",
    "BUILD_ID",
    "BUILD_NUMBER",
    "RUNNER_NAME",
    "TF_BUILD",
    "BUILDKITE",
    "TRAVIS",
    "CIRCLECI",
    "JENKINS_URL",
    "DRONE",
    "SEMAPHORE",
    "TEAMCITY_VERSION",
    "APPVEYOR",
    "CI_NAME",
)

# Symbols legitimately provided by libc / sqlite3 / jansson / audit rather than
# by a sessd library. Wrapping them needs __wrap_S in test sources, but they do
# not need a definition in build/**/*.a.
EXTERNAL_WRAP_RE = re.compile(
    r"^(?:malloc|calloc|realloc|free|open|open64|__open_2|__open64_2|close|read|write|"
    r"pipe|dup2|fork|setsid|link|rename|poll|__poll_chk|__read_chk|__syslog_chk|"
    r"__vsyslog_chk|syslog|vsyslog|clock_gettime|ferror|sqlite3_[A-Za-z0-9_]+|"
    r"json_[A-Za-z0-9_]+|audit_[A-Za-z0-9_]+)$"
)

# Real system-library symbols used as --wrap targets. Their definitions live in
# libc / libpam, not in build/**/*.a, so nm_defined_symbols() cannot see them.
# Each was verified with `nm -D` against the installed libraries:
#   libc.so.6  -> lstat, lstat64, chmod, bind, strsignal, fopen, fopen64,
#                 fclose, socket, fsync, prctl
#   libpam.so.0 -> pam_get_item, pam_syslog
KNOWN_SYSTEM_SYMBOLS = frozenset(
    {
        # libc
        "lstat",
        "lstat64",
        "chmod",
        "bind",
        "strsignal",
        "fopen",
        "fopen64",
        "fclose",
        "socket",
        "fsync",
        "prctl",
        # libpam
        "pam_get_item",
        "pam_syslog",
    }
)

# Legacy manual jobs: invoked directly by CI shell steps or by sibling scripts,
# never through meson's test() registration.
LEGACY_MANUAL_RE = re.compile(
    r"^(?:aarch64_.*|.*_package_test\.sh|.*_vm\.sh|.*_test_vm\.sh|.*_system_test\.sh|"
    r"container_client\.py|db_session_.*\.py|sandbox_.*|valgrind-wrapper\.sh|"
    r"mac_test_vm\.sh|pam_rootful.*\.sh|live_state_systemd\.sh|"
    r"sessd_containerized\.sh)$"
)

TEXT_SUFFIXES = (".c", ".h", ".py", ".sh", ".build", ".json", ".md")


class Report:
    """Collect machine-checkable findings."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.failures: list[dict[str, Any]] = []
        self.warnings: list[dict[str, Any]] = []
        self.infos: list[dict[str, Any]] = []
        self.stats: dict[str, Any] = {}

    def rel(self, path: Path | str) -> str:
        try:
            return str(Path(path).resolve().relative_to(self.root))
        except (ValueError, OSError):
            return str(path)

    def _entry(self, detector: str, file: str | Path, line: int, reason: str) -> dict[str, Any]:
        return {
            "file": self.rel(file) if isinstance(file, Path) else file,
            "line": int(line),
            "reason": f"[{detector}] {reason}",
        }

    def fail(self, detector: str, file: str | Path, line: int, reason: str) -> None:
        self.failures.append(self._entry(detector, file, line, reason))

    def warn(self, detector: str, file: str | Path, line: int, reason: str) -> None:
        self.warnings.append(self._entry(detector, file, line, reason))

    def info(self, detector: str, file: str | Path, line: int, reason: str) -> None:
        self.infos.append(self._entry(detector, file, line, reason))

    def as_dict(self) -> dict[str, Any]:
        return {
            "tool": "rot-gate",
            "root": str(self.root),
            "detectors": list(DETECTORS),
            "stats": self.stats,
            "failures": self.failures,
            "warnings": self.warnings,
            "infos": self.infos,
            "ok": not self.failures,
        }


def read_text(path: Path) -> str:
    try:
        return path.read_bytes().decode("utf-8", "replace")
    except OSError:
        return ""


def line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def discover_root(explicit: str | None) -> Path:
    """Resolve the repository root without trusting the current directory."""
    if explicit:
        candidate = Path(explicit).expanduser().resolve()
        if (candidate / "tests").is_dir() and (candidate / "include" / "sessd").is_dir():
            return candidate
        raise SystemExit(f"rot-gate: --root does not look like a sessd checkout: {candidate}")

    script_dir = Path(__file__).resolve().parent
    try:
        out = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            cwd=script_dir,
            capture_output=True,
            text=True,
            check=False,
        )
        if out.returncode == 0 and out.stdout.strip():
            return Path(out.stdout.strip()).resolve()
    except OSError:
        pass

    # Fail-closed fallback: walk up from the script looking for the layout.
    for parent in [script_dir, *script_dir.parents]:
        if (parent / "tests").is_dir() and (parent / "include" / "sessd").is_dir():
            return parent
    raise SystemExit("rot-gate: cannot locate repository root (not a sessd checkout?)")


def git_text(root: Path, args: list[str]) -> str:
    try:
        out = subprocess.run(
            ["git", *args], cwd=root, capture_output=True, text=True, check=False
        )
    except OSError:
        return ""
    return out.stdout if out.returncode == 0 else ""


def all_files(root: Path, subdir: str, suffixes: tuple[str, ...]) -> list[Path]:
    base = root / subdir
    if not base.is_dir():
        return []
    return sorted(p for p in base.rglob("*") if p.is_file() and p.suffix in suffixes)


def nm_defined_symbols(root: Path) -> set[str]:
    """Return global symbol names defined in every built library."""
    defined: set[str] = set()
    libs = sorted(
        p
        for p in (root / "build").rglob("*")
        if p.is_file() and p.suffix in (".a", ".so") and ".so." not in p.name
    )
    for lib in libs:
        try:
            out = subprocess.run(
                ["nm", "-g", "--defined-only", str(lib)],
                capture_output=True,
                text=True,
                check=False,
            )
        except OSError:
            continue
        for row in out.stdout.splitlines():
            parts = row.split()
            if len(parts) >= 3 and parts[1] in ("T", "D", "B", "R", "W", "V", "i"):
                defined.add(parts[2])
    return defined


def find_function_body(text: str, name: str) -> tuple[int, int] | None:
    """Locate a C function definition for *name* and return (start, end) offsets."""
    pattern = re.compile(
        r"(?m)^[ \t]*(?:(?:static|inline|extern)\s+)*"
        r"(?:[A-Za-z_]\w*\s+)*"
        + re.escape(name)
        + r"\s*\([^;{}]*\)\s*\{"
    )
    for match in pattern.finditer(text):
        brace = text.find("{", match.start())
        if brace < 0:
            continue
        depth = 0
        for i in range(brace, len(text)):
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    return match.start(), i + 1
    return None


def meson_test_blocks(text: str) -> list[tuple[int, str]]:
    """Yield (line, block) for each balanced ``test(...)`` call."""
    blocks: list[tuple[int, str]] = []
    for match in re.finditer(r"\btest\s*\(", text):
        start = match.end() - 1
        depth = 0
        i = start
        while i < len(text):
            if text[i] == "(":
                depth += 1
            elif text[i] == ")":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        blocks.append((line_of(text, match.start()), text[start : i + 1]))
    return blocks


def collect_wraps(meson_files: list[Path]) -> list[tuple[Path, int, str]]:
    wraps: list[tuple[Path, int, str]] = []
    for path in meson_files:
        text = read_text(path)
        for match in re.finditer(r"--wrap=([A-Za-z0-9_]+)", text):
            wraps.append((path, line_of(text, match.start()), match.group(1)))
    return wraps


# ---------------------------------------------------------------------------
# golden-update -- golden mutation
# ---------------------------------------------------------------------------
def detect_golden_update(root: Path, report: Report) -> None:
    helpers = all_files(root, "tests/helpers", (".sh",))
    guards = 0
    for path in helpers:
        text = read_text(path)
        if not re.search(r"\b[A-Z][A-Z0-9_]*_GOLDEN_UPDATE\b", text):
            continue
        guards += 1
        line = 1
        guard_line = re.search(r"if\s+\[.*GOLDEN_UPDATE.*\]\s*;?\s*then", text)
        if guard_line:
            line = line_of(text, guard_line.start())

        explicit_optin = "SESSD_GOLDEN_ALLOW_UPDATE" in text
        tty_check = bool(re.search(r"\[\s*-t\s+[012]\s*\]", text))
        equality_only = bool(
            re.search(
                r'case\s+"[^"]*ci_flag[^"]*"\s+in\s+1\s*\|\s*true', text, re.I
            )
        )
        known_markers = [m for m in CI_MARKERS if m in text]

        if not explicit_optin and not tty_check:
            report.fail(
                "golden-update",
                path,
                line,
                "golden-update guard is not fail-closed: no explicit "
                "SESSD_GOLDEN_ALLOW_UPDATE opt-in and no TTY check; an unknown "
                "runner can regenerate fixtures and stay green",
            )
        if equality_only and len(known_markers) <= 6:
            report.fail(
                "golden-update",
                path,
                line,
                "golden-update guard checks a fixed CI-marker list with "
                "equality (1|true); CI=false, BUILD_ID or an unrecognised "
                "runner bypasses it (any CI marker must fail)",
            )

    report.stats["golden_update_guards"] = guards

    # Changed goldens require an explicit intent marker inside the diff.
    diffs = git_text(root, ["diff", "--no-color", "--", "tests/fixtures"])
    diffs += git_text(root, ["diff", "--cached", "--no-color", "--", "tests/fixtures"])
    changed = 0
    for section in re.split(r"(?=^diff --git )", diffs, flags=re.M):
        path_match = re.match(r"diff --git a/(\S+) b/(\S+)", section)
        if not path_match:
            continue
        relpath = path_match.group(2)
        if not relpath.startswith("tests/fixtures/"):
            continue
        if not relpath.endswith((".out", ".err", ".rc")):
            continue
        changed += 1
        added = [ln[1:] for ln in section.splitlines() if ln.startswith("+")]
        if not any("golden-intent:" in ln for ln in added):
            report.fail(
                "golden-update",
                relpath,
                0,
                "changed golden has no 'golden-intent:' marker in the git diff",
            )
    report.stats["changed_goldens"] = changed


# ---------------------------------------------------------------------------
# skip-accounting -- skip accounting
# ---------------------------------------------------------------------------
def detect_skip_accounting(root: Path, report: Report) -> None:
    gated: dict[str, tuple[str, str, int]] = {}
    for path in all_files(root, "tests", (".build",)):
        text = read_text(path)
        for line, block in meson_test_blocks(text):
            name_match = re.search(r"['\"]([^'\"]+)['\"]", block)
            if not name_match:
                continue
            name = name_match.group(1)
            env_match = re.search(r"env\s*:\s*\{([^}]*)\}", block, re.S)
            if not env_match:
                continue
            for var in re.findall(r"['\"]([A-Z][A-Z0-9_]*_TEST)['\"]\s*:", env_match.group(1)):
                gated[name] = (path.name, var, line)
    report.stats["gated_tests"] = len(gated)

    manifest_paths = [
        root / "tests" / "skip-manifest.json",
        root / "tests" / "expected-skips.json",
        root / ".github" / "skip-manifest.json",
    ]
    manifest_path = next((p for p in manifest_paths if p.is_file()), None)
    manifest: dict[str, Any] = {}
    if manifest_path is not None:
        try:
            loaded = json.loads(read_text(manifest_path))
            if isinstance(loaded, dict):
                manifest = loaded.get("tests", loaded)
        except (ValueError, TypeError):
            manifest = {}

    for name, (meson_name, var, line) in sorted(gated.items()):
        if manifest_path is None:
            report.fail(
                "skip-accounting",
                f"tests/{meson_name}",
                line,
                f"gated test '{name}' (env {var}) has no expected-SKIP manifest; "
                "create tests/skip-manifest.json",
            )
        elif name not in manifest:
            report.fail(
                "skip-accounting",
                f"tests/{meson_name}",
                line,
                f"gated test '{name}' (env {var}) is missing from the expected-SKIP manifest",
            )

    # A targeted job (gate == 1) must never report SKIP.
    skip_count = 0
    log_dir = root / "build" / "meson-logs"
    if log_dir.is_dir():
        for log in sorted(log_dir.glob("testlog.json")):
            for row in read_text(log).splitlines():
                if not row.strip():
                    continue
                try:
                    record = json.loads(row)
                except ValueError:
                    continue
                result = str(record.get("result", ""))
                rc = record.get("returncode")
                if result != "SKIP" and rc != 77:
                    continue
                skip_count += 1
                env = record.get("env") or {}
                enabled = [
                    k
                    for k, v in env.items()
                    if isinstance(k, str) and k.endswith("_TEST") and str(v) == "1"
                ]
                if enabled:
                    name = str(record.get("name", "<unknown>"))
                    report.fail(
                        "skip-accounting",
                        str(log.relative_to(root)),
                        0,
                        f"gated test '{name}' SKIPped in a targeted job (gate {enabled[0]}=1)",
                    )
    report.stats["observed_skips"] = skip_count

    # SKIP-as-PASS: an SKIP diagnostic followed by a success return/exit.
    skip_as_pass = 0
    scripts = all_files(root, "tests/integration", (".sh", ".py")) + all_files(
        root, "tests/unit", (".sh", ".py")
    )
    for path in scripts:
        lines = read_text(path).splitlines()
        for i, line in enumerate(lines):
            if not re.search(r"\bSKIP\b", line):
                continue
            if not re.search(r"\becho\b|\bprint\s*\(", line):
                continue
            window = lines[i : i + 4]
            if any(re.search(r"\b(?:return|exit)\s+0\b", w) for w in window):
                skip_as_pass += 1
                report.fail(
                    "skip-accounting",
                    path,
                    i + 1,
                    "SKIP branch returns 0 (SKIP-as-PASS); use exit/return 77 so "
                    "Meson reports SKIP instead of a false PASS",
                )
    report.stats["skip_as_pass"] = skip_as_pass


# ---------------------------------------------------------------------------
# test-liveness -- test target liveness
# ---------------------------------------------------------------------------

# Exported sessd_* APIs exercised through callers rather than a direct test.
# Reported as infos, never a failure. Keyed by API name -> why that is enough.
INDIRECT_COVERAGE: dict[str, str] = {
    # Truncating display-string copy; exercised via db.c, util_wtmp.c and
    # pam_sessd.c callers that own the user-visible behaviour.
    "sessd_copy_truncate": "covered via db/util_wtmp/pam callers",
    # PRAGMA integrity_check wrapper; reached through db maintenance paths.
    "sessd_db_integrity_check": "covered via db maintenance callers",
    # Default live-state ops adapter; installed by the public live-state init
    # path (live_state.c) that tests exercise.
    "sessd_live_state_default_ops": "covered via live-state init caller",
    # Fatal log helper; a process-terminating path reached from main.c/pam.
    "sessd_log_fatal": "covered via main/pam startup paths",
    # Runtime log-level change; driven by the varlink config path in main.c.
    "sessd_log_set_level": "covered via main.c config caller",
    # /proc/<pid>/stat start-ticks reader; reached via varlink_dispatch.c.
    "sessd_pid_monitor_read_start_ticks": "covered via varlink_dispatch caller",
    # Spool usage accounting; reached through the spool quota check (spool.c).
    "sessd_spool_calculate_usage": "covered via spool quota caller",
    # Idle-timeout computation; reached via the daemon.c event loop.
    "sessd_varlink_server_next_timeout_ms": "covered via daemon event loop",
    # Shadow-writer replacement; driven by the varlink config path in main.c.
    "sessd_varlink_server_set_shadow": "covered via main.c config caller",
}


def detect_test_liveness(root: Path, report: Report) -> None:
    c_files = all_files(root, "tests", (".c",))
    defined: set[str] = set()
    func_re = re.compile(
        r"(?m)^[ \t]*(?:(?:static|inline|extern)\s+)*(?:[A-Za-z_]\w*\s+)*"
        r"([A-Za-z_]\w*)\s*\([^;{}]*\)\s*\{"
    )
    for cfile in c_files:
        for match in func_re.finditer(read_text(cfile)):
            defined.add(match.group(1))

    run_tests = 0
    for path in c_files:
        text = read_text(path)
        for match in re.finditer(r"\bRUN_TEST\s*\(\s*(?:&([\w.]+)|([\w.]+))\s*\)", text):
            name = match.group(1) or match.group(2)
            run_tests += 1
            if name not in defined and f"test_{name}" not in defined:
                report.fail(
                    "test-liveness",
                    path,
                    line_of(text, match.start()),
                    f"RUN_TEST({name}) names no existing function (dead test target)",
                )
    report.stats["run_test_entries"] = run_tests

    lib_defined = nm_defined_symbols(root)
    wraps = collect_wraps(all_files(root, "tests", (".build",)))
    dead_sessd_wraps = 0
    for path, line, symbol in wraps:
        if symbol.startswith("sessd_") and symbol not in lib_defined:
            dead_sessd_wraps += 1
            report.fail(
                "test-liveness",
                path,
                line,
                f"--wrap={symbol} wraps a sessd_* symbol that exists in no built library",
            )
    report.stats["dead_sessd_wraps"] = dead_sessd_wraps

    # Exported sessd_* APIs from the public headers must be referenced by tests.
    header_apis: set[str] = set()
    for header in all_files(root, "include/sessd", (".h",)):
        for match in re.finditer(r"\b(sessd_[A-Za-z0-9_]+)\s*\(", read_text(header)):
            header_apis.add(match.group(1))
    exported = {api for api in header_apis if api in lib_defined}
    test_text = "\n".join(
        read_text(p)
        for p in all_files(root, "tests", TEXT_SUFFIXES)
        if "__pycache__" not in str(p)
    )
    uncovered = sorted(api for api in exported if api not in test_text)
    for api in uncovered:
        note = INDIRECT_COVERAGE.get(api)
        if note is not None:
            report.info(
                "test-liveness",
                "include/sessd",
                0,
                f"exported API {api}() is not referenced by any test "
                f"(covered via {note})",
            )
        else:
            report.warn(
                "test-liveness",
                "include/sessd",
                0,
                f"exported API {api}() is not referenced by any test",
            )
    report.stats["exported_sessd_apis"] = len(exported)
    report.stats["uncovered_sessd_apis"] = len(uncovered)
    report.stats["indirectly_covered_sessd_apis"] = sum(
        1 for api in uncovered if api in INDIRECT_COVERAGE
    )


# ---------------------------------------------------------------------------
# meson-registration -- meson registration
# ---------------------------------------------------------------------------
def detect_meson_registration(root: Path, report: Report) -> None:
    intro_names: set[str] = set()
    intro_files = sorted((root / "build").glob("meson-info/intro-tests.json"))
    if not intro_files:
        report.fail(
            "meson-registration",
            "build/meson-info/intro-tests.json",
            0,
            "intro-tests.json not found; registration cannot be verified (fail-closed)",
        )
    for intro in intro_files:
        try:
            data = json.loads(read_text(intro))
        except ValueError:
            report.fail("meson-registration", intro, 0, "intro-tests.json is not valid JSON")
            continue
        for test in data if isinstance(data, list) else []:
            for cmd in test.get("cmd", []):
                intro_names.add(Path(cmd).name)

    meson_names: set[str] = set()
    for meson in sorted(root.rglob("meson.build")):
        for match in re.finditer(r"['\"]([^'\"]+\.(?:c|py|sh))['\"]", read_text(meson)):
            meson_names.add(Path(match.group(1)).name)

    ci_text = "\n".join(
        read_text(p)
        for p in (root / ".github/workflows").glob("*")
        if p.is_file()
    )
    script_text = "\n".join(
        read_text(p) for p in all_files(root, "tests", (".sh", ".py", ".c", ".build"))
    )
    refs = intro_names | meson_names

    unregistered = 0
    for path in all_files(root, "tests", (".c", ".py", ".sh")):
        rel = str(path.relative_to(root))
        if any(part in ("helpers", "fixtures", "envs", "__pycache__") for part in path.parts):
            continue
        if "fuzz/corpus" in rel:
            continue
        text = read_text(path)
        if path.suffix == ".c":
            feature = bool(re.search(r"RUN_TEST\(|TEST_MAIN|sessd_test_run\(|ASSERT_", text))
        elif path.suffix == ".py":
            feature = bool(re.search(r"def test_|if __name__|sys\.argv|SKIP|FAIL", text))
        else:
            feature = bool(re.search(r"set -e|\bfail\(\)|SKIP|PASS|return 77|exit 77", text))
        if not feature:
            continue
        if path.name in refs or path.name in ci_text or rel in ci_text:
            continue
        if re.search(r"\b" + re.escape(path.name) + r"\b", script_text):
            continue
        if LEGACY_MANUAL_RE.match(path.name):
            continue
        unregistered += 1
        report.fail(
            "meson-registration",
            path,
            0,
            "test-feature file is not registered in intro-tests.json / meson.build "
            "(not a legacy manual job)",
        )
    report.stats["unregistered_test_files"] = unregistered
    report.stats["intro_registered_tests"] = len(intro_names)


# ---------------------------------------------------------------------------
# fixture-coverage -- fixture coverage
# ---------------------------------------------------------------------------
def detect_fixture_coverage(root: Path, report: Report) -> None:
    case_names: set[str] = set()
    for script in all_files(root, "tests/integration", (".sh",)):
        text = read_text(script)
        for match in re.finditer(r"\b\w*case\w*\s+([A-Za-z][A-Za-z0-9_]*)\b", text):
            case_names.add(match.group(1))

    goldens = 0
    for base in ("tests/fixtures/cli", "tests/fixtures/tools"):
        directory = root / base
        if not directory.is_dir():
            continue
        for case_dir in sorted(p for p in directory.iterdir() if p.is_dir()):
            stems: dict[str, set[str]] = {}
            for f in case_dir.iterdir():
                if f.suffix in (".out", ".err", ".rc"):
                    stems.setdefault(f.stem, set()).add(f.suffix)
            for stem, suffixes in sorted(stems.items()):
                goldens += 1
                missing = {".out", ".err", ".rc"} - suffixes
                if missing:
                    report.fail(
                        "fixture-coverage",
                        case_dir / stem,
                        0,
                        f"golden case '{stem}' is missing {sorted(missing)}",
                    )
                if stem not in case_names:
                    report.fail(
                        "fixture-coverage",
                        case_dir / stem,
                        0,
                        f"orphan golden '{stem}' has no matching *_case in integration scripts",
                    )
            for rc in sorted(case_dir.glob("*.rc")):
                value = read_text(rc).strip()
                if not re.fullmatch(r"-?\d+", value):
                    report.fail("fixture-coverage", rc, 0, f".rc file is not numeric: {value!r}")
    report.stats["golden_triplets"] = goldens
    report.stats["fixture_case_names"] = len(case_names)


# ---------------------------------------------------------------------------
# assert-vitality -- assert vitality
# ---------------------------------------------------------------------------

# Cases whose lack of ASSERT_* is the point of the probe: they check that the
# harness rejects unasserted cases. Keyed by test file -> case names.
INTENTIONAL_NEGATIVE_CONTROLS: dict[str, frozenset[str]] = {
    "tests/unit/harness_probe.c": frozenset({"no_assert", "zero_cases", "crash_second"}),
}


def detect_assert_vitality(root: Path, report: Report) -> None:
    c_files = all_files(root, "tests", (".c",))
    no_assert = 0
    for path in c_files:
        text = read_text(path)
        allowed = INTENTIONAL_NEGATIVE_CONTROLS.get(report.rel(path), frozenset())
        for match in re.finditer(r"\bRUN_TEST\s*\(\s*(?:&([\w.]+)|([\w.]+))\s*\)", text):
            name = match.group(1) or match.group(2)
            body = find_function_body(text, name)
            if body is None:
                continue  # liveness is reported by test-liveness
            if not re.search(r"\bASSERT_[A-Z0-9_]+\b", text[body[0] : body[1]]):
                no_assert += 1
                reason = (
                    f"registered test '{name}' has no ASSERT_* -- it cannot detect a regression"
                )
                if name in allowed:
                    report.info(
                        "assert-vitality",
                        path,
                        line_of(text, match.start()),
                        reason + " (intentional probe case)",
                    )
                else:
                    report.fail(
                        "assert-vitality",
                        path,
                        line_of(text, match.start()),
                        reason,
                    )
    report.stats["assertless_tests"] = no_assert

    tautologies = 0
    eq_re = re.compile(r"ASSERT_EQ_INT\s*\(\s*([^,]+?)\s*,\s*([^,()]+?)\s*\)")
    for path in c_files:
        text = read_text(path)
        for match in eq_re.finditer(text):
            if match.group(1).strip() == match.group(2).strip():
                tautologies += 1
                report.fail(
                    "assert-vitality",
                    path,
                    line_of(text, match.start()),
                    "ASSERT_EQ_INT(x, x) is a tautology and asserts nothing",
                )
    report.stats["tautological_asserts"] = tautologies

    # Static TAP: literal plans must cover literal ok numbers.
    tap_issues = 0
    for path in c_files:
        text = read_text(path)
        plans = [int(n) for n in re.findall(r"1\.\.(\d+)", text)]
        oks = [int(n) for n in re.findall(r"\bok\s+(\d+)\s+-", text)]
        if plans and oks:
            limit = max(plans)
            bad = [n for n in oks if n > limit]
            if bad:
                tap_issues += 1
                report.fail(
                    "assert-vitality",
                    path,
                    0,
                    f"TAP plan 1..{limit} does not cover ok numbers {sorted(set(bad))}",
                )
    report.stats["static_tap_issues"] = tap_issues

    # Dynamic TAP from the recorded Meson log: each emitted plan must match the
    # following run of result lines.
    log = root / "build" / "meson-logs" / "testlog.txt"
    if log.is_file():
        chunk = read_text(log)
        for match in re.finditer(r"(?m)^1\.\.(\d+)\s*$", chunk):
            plan = int(match.group(1))
            tail = chunk[match.end() :]
            end = re.search(r"(?m)^(?:ok|not ok)\s", tail)
            segment = tail[: end.start()] if end else tail
            ok_count = len(re.findall(r"(?m)^(?:ok|not ok)\s+\d+", segment))
            if ok_count and ok_count != plan:
                report.fail(
                    "assert-vitality",
                    log,
                    0,
                    f"TAP plan is 1..{plan} but {ok_count} result lines were emitted",
                )
                break


# ---------------------------------------------------------------------------
# wrap-integrity -- wrap integrity
# ---------------------------------------------------------------------------
def detect_wrap_integrity(root: Path, report: Report) -> None:
    wraps = collect_wraps(all_files(root, "tests", (".build",)))
    source_text = "\n".join(
        read_text(p)
        for p in all_files(root, "tests", TEXT_SUFFIXES)
        if "__pycache__" not in str(p)
    )
    lib_defined = nm_defined_symbols(root)

    missing_impl = 0
    missing_target = 0
    for path, line, symbol in wraps:
        if f"__wrap_{symbol}" not in source_text:
            missing_impl += 1
            report.fail(
                "wrap-integrity",
                path,
                line,
                f"--wrap={symbol} has no __wrap_{symbol} implementation in test sources",
            )
        if (
            symbol not in lib_defined
            and not EXTERNAL_WRAP_RE.match(symbol)
            and symbol not in KNOWN_SYSTEM_SYMBOLS
        ):
            missing_target += 1
            report.fail(
                "wrap-integrity",
                path,
                line,
                f"--wrap={symbol} target exists in neither a built library nor a known system library",
            )
    report.stats["wrap_directives"] = len(wraps)
    report.stats["wraps_missing_impl"] = missing_impl
    report.stats["wraps_missing_target"] = missing_target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Meta-gate against test rot")
    parser.add_argument("--root", help="repository root (default: discovered from git)")
    parser.add_argument("--json-out", help="also write the JSON report to this path")
    parser.add_argument("--quiet", action="store_true", help="suppress stdout report")
    args = parser.parse_args(argv)

    root = discover_root(args.root)
    report = Report(root)

    detect_golden_update(root, report)
    detect_skip_accounting(root, report)
    detect_test_liveness(root, report)
    detect_meson_registration(root, report)
    detect_fixture_coverage(root, report)
    detect_assert_vitality(root, report)
    detect_wrap_integrity(root, report)

    payload = json.dumps(report.as_dict(), indent=2, sort_keys=False)
    if not args.quiet:
        print(payload)
    if args.json_out:
        Path(args.json_out).write_text(payload + "\n", encoding="utf-8")
    return 1 if report.failures else 0


if __name__ == "__main__":
    sys.exit(main())
