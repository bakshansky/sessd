#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Mutation gate for the sessd fixes.

Reads ``tools/dev/mutations.json`` (a list of single find->replace mutants),
and for every mutant:

  1. makes a throwaway copy of the current working tree under /tmp/sessd-scratch
     (a copy, not a git worktree: fixes may still be uncommitted);
  2. applies exactly one find->replace to one file in that copy;
  3. runs ``meson setup`` + ``ninja`` (fresh build dir inside the copy);
  4. runs the one meson test named by the mutant;
  5. requires RED: non-zero exit AND ``expected_fail_signature`` found in the
     combined output;
  6. removes the sandbox.

CLI
  --list              print the registry (and validate find-uniqueness)
  --check             run every mutant, human-readable report
  --score             run every mutant, print JSON {mutation_id: killed?}
                      and exit 1 when the P0 mutation score is < 100%
  --only ID[,ID...]   restrict to those mutants
  --timeout SECONDS   per-mutation wall-clock budget (default 300)
  --no-baseline       skip the "baseline is green" pre-flight
  --keep-sandboxes    do not delete sandboxes (debugging)
  --root PATH         repository root (default: parent of tools/dev)
  --sandbox-root PATH parent dir for sandboxes (default: /tmp/sessd-scratch)

Exit codes
  0  all requested mutants killed and P0 gate satisfied
  1  P0 gate failed (a P0 mutant survived, or a P0 test was not covered)
  2  a non-P0 mutant survived (--check/--score with no P0 failure)
  3  harness/registry error (bad JSON, missing tool, ambiguous find, ...)
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

REGISTRY_NAME = "mutations.json"
DEFAULT_SANDBOX_ROOT = "/tmp/sessd-scratch"
IGNORE_NAMES = {
    ".git",
    "ai",
    "build",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
}
# Builds created by earlier CI steps (e.g. build-cov under sudo) can contain
# root-only .gcda files. They are never part of a fresh sandbox build, so skip
# them instead of failing the copy on a permission error.
BUILD_DIR_PREFIXES = ("build", "musl-out")
IGNORE_SUFFIXES = (".pyc", ".pyo", ".gcda", ".gcno")


class GateError(Exception):
    """Fatal harness/registry problem (exit 3)."""


@dataclass
class Mutation:
    id: str
    test: str
    file: str
    find: str
    replace: str
    signature: re.Pattern[str]
    signature_text: str
    p0: bool
    note: str

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "Mutation":
        required = ("id", "test", "file", "find", "replace", "expected_fail_signature")
        missing = [key for key in required if not isinstance(raw.get(key), str) or not raw[key]]
        if missing:
            raise GateError(f"mutation {raw.get('id', '?')!r}: missing/empty fields: {missing}")
        try:
            signature = re.compile(raw["expected_fail_signature"])
        except re.error as exc:
            raise GateError(f"mutation {raw['id']}: bad signature regex: {exc}") from exc
        return cls(
            id=raw["id"],
            test=raw["test"],
            file=raw["file"],
            find=raw["find"],
            replace=raw["replace"],
            signature=signature,
            signature_text=raw["expected_fail_signature"],
            p0=bool(raw.get("p0", False)),
            note=str(raw.get("note", "")),
        )


@dataclass
class Result:
    mutation: Mutation
    killed: bool
    reason: str
    seconds: float
    output_tail: str


def load_registry(path: Path) -> list[Mutation]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise GateError(f"cannot read registry {path}: {exc}") from exc
    entries = data.get("mutations") if isinstance(data, dict) else None
    if not isinstance(entries, list) or not entries:
        raise GateError(f"registry {path} has no non-empty 'mutations' list")
    mutations = [Mutation.from_dict(entry) for entry in entries]
    ids = [m.id for m in mutations]
    duplicates = {i for i in ids if ids.count(i) > 1}
    if duplicates:
        raise GateError(f"duplicate mutation ids: {sorted(duplicates)}")
    return mutations


def check_finds(mutations: Iterable[Mutation], root: Path) -> None:
    """Each find must occur exactly once in the current tree."""
    for mutation in mutations:
        target = root / mutation.file
        if not target.is_file():
            raise GateError(f"{mutation.id}: no such file: {mutation.file}")
        text = target.read_text(encoding="utf-8")
        count = text.count(mutation.find)
        if count != 1:
            raise GateError(
                f"{mutation.id}: find occurs {count} times in {mutation.file} "
                f"(expected exactly once)"
            )
        if mutation.find == mutation.replace:
            raise GateError(f"{mutation.id}: find and replace are identical")


def ignore_tree(directory: str, names: list[str]) -> set[str]:
    ignored = {name for name in names if name in IGNORE_NAMES}
    return ignored


def make_sandbox(root: Path, sandbox_parent: Path, mutation: Mutation) -> Path:
    sandbox_parent.mkdir(parents=True, exist_ok=True)
    prefix = f"sessd-mut-{mutation.id}-"
    sandbox = Path(tempfile.mkdtemp(prefix=prefix, dir=str(sandbox_parent)))
    for item in root.iterdir():
        if item.name in IGNORE_NAMES:
            continue
        if item.name.endswith(IGNORE_SUFFIXES) or item.name.startswith(BUILD_DIR_PREFIXES):
            continue
        dest = sandbox / item.name
        if item.is_symlink():
            os.symlink(os.readlink(item), dest)
        elif item.is_dir():
            shutil.copytree(
                item,
                dest,
                symlinks=True,
                ignore=ignore_tree,
            )
        else:
            shutil.copy2(item, dest)
    return sandbox


def run_cmd(argv: list[str], cwd: Path, timeout: int) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            argv,
            cwd=str(cwd),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        out = exc.output or ""
        if isinstance(out, bytes):
            out = out.decode("utf-8", errors="replace")
        raise GateError(f"timeout after {timeout}s: {' '.join(argv)}") from exc
    except OSError as exc:
        raise GateError(f"cannot run {' '.join(argv)}: {exc}") from exc


def prepare_build(sandbox: Path, timeout: int) -> None:
    """Fresh meson setup + ninja build inside the sandbox."""
    setup = run_cmd(
        ["meson", "setup", "build", "-Dtests=true", "-Dpam=disabled", "-Dsystemd=disabled"],
        sandbox,
        timeout,
    )
    if setup.returncode != 0:
        raise GateError(f"meson setup failed:\n{setup.stdout[-4000:]}")
    build = run_cmd(["ninja", "-C", "build"], sandbox, timeout)
    if build.returncode != 0:
        raise GateError(f"ninja build failed:\n{build.stdout[-4000:]}")


def run_test(sandbox: Path, test: str, timeout: int) -> subprocess.CompletedProcess[str]:
    return run_cmd(
        ["meson", "test", "-C", "build", "--no-rebuild", "--print-errorlogs", test],
        sandbox,
        timeout,
    )


def baseline_green(sandbox: Path, tests: set[str], timeout: int) -> dict[str, bool]:
    """Pre-flight: every test we mutate must be green before mutation."""
    green: dict[str, bool] = {}
    for test in sorted(tests):
        proc = run_test(sandbox, test, timeout)
        green[test] = proc.returncode == 0
    return green


def evaluate(
    mutation: Mutation,
    root: Path,
    sandbox_parent: Path,
    timeout: int,
    keep_sandboxes: bool,
    green: dict[str, bool] | None,
) -> Result:
    started = time.monotonic()
    sandbox: Path | None = None
    original: bytes | None = None
    try:
        if green is not None and not green.get(mutation.test, False):
            return Result(mutation, False, "baseline not green", 0.0, "")

        sandbox = make_sandbox(root, sandbox_parent, mutation)
        target = sandbox / mutation.file
        original = target.read_bytes()
        text = original.decode("utf-8")
        if text.count(mutation.find) != 1:
            return Result(mutation, False, "find not unique in sandbox", 0.0, "")
        target.write_text(text.replace(mutation.find, mutation.replace, 1), encoding="utf-8")

        prepare_build(sandbox, timeout)
        proc = run_test(sandbox, mutation.test, timeout)
        output = proc.stdout
        red = proc.returncode != 0
        matched = bool(mutation.signature.search(output))
        killed = red and matched
        if not red:
            reason = "survived (test stayed GREEN)"
        elif not matched:
            reason = f"RED but signature {mutation.signature_text!r} not found"
        else:
            reason = "killed"
        return Result(mutation, killed, reason, time.monotonic() - started, output[-1200:])
    except GateError as exc:
        return Result(mutation, False, f"harness error: {exc}", time.monotonic() - started, "")
    finally:
        if original is not None and sandbox is not None:
            try:
                (sandbox / mutation.file).write_bytes(original)
            except OSError:
                pass
        if sandbox is not None and not keep_sandboxes:
            shutil.rmtree(sandbox, ignore_errors=True)


def p0_tests(mutations: Iterable[Mutation]) -> set[str]:
    return {m.test for m in mutations if m.p0}


def print_list(mutations: list[Mutation], root: Path) -> None:
    check_finds(mutations, root)
    print(f"registry: {len(mutations)} mutation(s)")
    for m in mutations:
        flag = "P0" if m.p0 else "  "
        print(f"{m.id:>5} [{flag}] {m.test:<16} {m.file}")
        print(f"        find: {m.find.splitlines()[0]!r}")
        print(f"        red : {m.signature_text}")


def evaluate_all(
    mutations: list[Mutation],
    root: Path,
    sandbox_parent: Path,
    timeout: int,
    keep_sandboxes: bool,
    run_baseline: bool,
) -> list[Result]:
    if shutil.which("meson") is None or shutil.which("ninja") is None:
        raise GateError("meson and ninja must be available on PATH")
    green: dict[str, bool] | None = None
    if run_baseline:
        probe = make_sandbox(root, sandbox_parent, Mutation(
            id="BASELINE", test="", file="", find="x", replace="x",
            signature=re.compile("x"), signature_text="x", p0=False, note="",
        ))
        try:
            prepare_build(probe, timeout)
            green = baseline_green(probe, {m.test for m in mutations}, timeout)
        finally:
            shutil.rmtree(probe, ignore_errors=True)
        non_green = sorted(t for t, ok in green.items() if not ok)
        if non_green:
            raise GateError(f"baseline tests are not green: {non_green}")

    results: list[Result] = []
    for mutation in mutations:
        result = evaluate(mutation, root, sandbox_parent, timeout, keep_sandboxes, green)
        results.append(result)
        verdict = "KILLED" if result.killed else "SURVIVED"
        print(
            f"[{verdict:8}] {mutation.id} {mutation.test:<16} "
            f"{result.seconds:5.1f}s  {result.reason}",
            flush=True,
        )
    return results


def summary(results: list[Result]) -> dict[str, Any]:
    killed = [r for r in results if r.killed]
    p0_results = [r for r in results if r.mutation.p0]
    p0_killed = [r for r in p0_results if r.killed]
    tests = p0_tests(r.mutation for r in results)
    covered = {r.mutation.test for r in killed if r.mutation.test in tests}
    uncovered = sorted(tests - covered)
    return {
        "killed": len(killed),
        "total": len(results),
        "score": round(len(killed) / len(results), 4) if results else 0.0,
        "p0_killed": len(p0_killed),
        "p0_total": len(p0_results),
        "p0_score": round(len(p0_killed) / len(p0_results), 4) if p0_results else 1.0,
        "p0_tests": sorted(tests),
        "p0_tests_covered": sorted(covered),
        "p0_tests_uncovered": uncovered,
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--list", action="store_true", help="list and validate the registry")
    mode.add_argument("--check", action="store_true", help="run all mutants (human report)")
    mode.add_argument("--score", action="store_true", help="run all mutants (JSON score)")
    parser.add_argument("--only", default="", help="comma-separated mutation ids")
    parser.add_argument("--timeout", type=int, default=300, help="per-mutation budget (seconds)")
    parser.add_argument("--no-baseline", action="store_true", help="skip green pre-flight")
    parser.add_argument("--keep-sandboxes", action="store_true", help="keep temp sandboxes")
    parser.add_argument("--root", default="", help="repository root")
    parser.add_argument("--sandbox-root", default=DEFAULT_SANDBOX_ROOT, help="sandbox parent")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    script_dir = Path(__file__).resolve().parent
    root = Path(args.root).resolve() if args.root else script_dir.parent.parent
    registry_path = script_dir / REGISTRY_NAME
    try:
        registry = load_registry(registry_path)
        if args.only:
            wanted = {item.strip() for item in args.only.split(",") if item.strip()}
            registry = [m for m in registry if m.id in wanted]
            if not registry:
                raise GateError(f"--only matched no mutations: {sorted(wanted)}")
        check_finds(registry, root)

        if args.list:
            print_list(registry, root)
            return 0

        results = evaluate_all(
            registry,
            root,
            Path(args.sandbox_root),
            args.timeout,
            args.keep_sandboxes,
            run_baseline=not args.no_baseline,
        )
    except GateError as exc:
        print(f"mutation-gate: error: {exc}", file=sys.stderr)
        return 3

    info = summary(results)
    if args.score:
        print(json.dumps({r.mutation.id: r.killed for r in results}, indent=2, sort_keys=True))
    print(
        "mutation-gate: {killed}/{total} killed (score {score:.1%}); "
        "P0 {p0_killed}/{p0_total} ({p0_score:.1%}); uncovered P0 tests: {uncovered}".format(
            uncovered=info["p0_tests_uncovered"] or "none", **info
        ),
        file=sys.stderr,
    )

    p0_gate_ok = (
        info["p0_killed"] == info["p0_total"] and not info["p0_tests_uncovered"]
    )
    if not p0_gate_ok:
        return 1
    if any(not r.killed for r in results):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
