#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
set -euo pipefail

# Monkey-check of the self-hosted runner contract:
#   JSON manifest  vs  real `runs-on`/environment/wrapper usage
#   in the six workflow YAML files  vs  binaries/images installed on this host.
#
# Usage:
#   bash verify-contract.sh <role>            # sessd-heavy | trusted-only | systemd-vm
#   bash verify-contract.sh <role> --yaml-check --root /path/to/sessd
#
# Reads .github/workflows/RUNNER-REQUIREMENTS.json with python3 stdlib only.
# Prints a JSON report on stdout; exit 0 = all checks passed, exit 1 = discrepancy.

usage() {
  sed -n '1,20p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

if [[ $# -lt 1 || "$1" == "-h" || "$1" == "--help" ]]; then
  usage
  exit 1
fi

ROLE="$1"; shift
case "$ROLE" in
  sessd-heavy|trusted-only|systemd-vm) ;;
  *)
    echo "ERROR: unknown role '$ROLE' (expected sessd-heavy|trusted-only|systemd-vm)" >&2
    exit 1
    ;;
esac

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT=""
WORKFLOWS_DIR=""
YAML_CHECK=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --root) ROOT="$2"; shift 2 ;;
    --workflows-dir) WORKFLOWS_DIR="$2"; shift 2 ;;
    --yaml-check) YAML_CHECK=1; shift ;;
    *) echo "ERROR: unknown argument '$1'" >&2; exit 1 ;;
  esac
done
export ROLE SCRIPT_DIR ROOT WORKFLOWS_DIR YAML_CHECK

exec python3 - "$@" <<'PY'
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROLE = os.environ["ROLE"]
SCRIPT_DIR = Path(os.environ["SCRIPT_DIR"])
BASE_LABELS = ["self-hosted", "linux", "x64"]
EXPECTED_LABELS = BASE_LABELS + [ROLE]
EXPECTED_ENV = {
    "sessd-heavy": "self-hosted",
    "trusted-only": "trusted-only",
    "systemd-vm": "vm",
}[ROLE]

# Capability -> executables; satisfied when ANY candidate resolves.
CAPABILITY_BINARIES = {
    "meson/ninja": ["meson", "ninja"],
    "gcc with ccache": ["gcc", "ccache"],
    "python3": ["python3"],
    "clang": ["clang"],
    "clang-tidy": ["clang-tidy"],
    "libfuzzer": ["clang"],
    "asan": ["clang"],
    "ubsan": ["clang"],
    "tsan": ["clang"],
    "valgrind": ["valgrind"],
    "gcovr": ["gcovr"],
    "doxygen": ["doxygen"],
    "gh CLI with GH_TOKEN (corpus restore)": ["gh"],
    "rootful": ["podman"],
    "rootful pam/netlink": ["podman"],
    "PAM stack (libpam)": ["su"],
    "systemd PID1": ["systemctl"],
    "logind": ["loginctl"],
    "machinectl": ["machinectl"],
    "podman images": ["podman"],
    "root podman store (sudo podman pull)": ["podman"],
    "qemu-aarch64": ["qemu-aarch64-static"],
    "qemu-system-aarch64 guest image": ["qemu-system-aarch64"],
    "aarch64 cross toolchain": ["aarch64-linux-gnu-gcc"],
    "qemu-user-static": ["qemu-aarch64-static"],
    "pahole": ["pahole"],
    "passwordless sudo wrapper": ["sudo"],
    "sudo -n": ["sudo"],
}
CAPABILITY_LIBRARIES = {
    "clang ASan/libFuzzer runtime (link probe)": ["@asan-link-probe"],
    "host PID/network namespace": ["nsenter"],
    "CAP_NET_ADMIN": None,  # probed via /proc/self/status CapEff bit 12
}
COMMON_BINARIES = ["bash", "python3", "git", "curl", "jq", "podman"]


def command_available(cmd):
    parts = cmd if isinstance(cmd, list) else [cmd]
    if not parts or shutil.which(parts[0]) is None:
        return False
    if len(parts) > 1 and parts[0] in ("clang", "gcc"):
        try:
            proc = subprocess.run(parts, capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.SubprocessError):
            return False
        value = proc.stdout.strip()
        return proc.returncode == 0 and bool(value) and value != parts[-1] and Path(value).exists()
    return True


def capability_ok(cap):
    if cap in CAPABILITY_LIBRARIES:
        spec = CAPABILITY_LIBRARIES[cap]
        if spec is None:
            try:
                for line in Path("/proc/self/status").read_text().splitlines():
                    if line.startswith("CapEff:"):
                        return bool(int(line.split()[1], 16) & (1 << 12))
            except (OSError, ValueError, IndexError):
                pass
            return False
        if spec == ["@asan-link-probe"]:
            # clang resolves the versioned ASan runtime name itself; a literal
            # print-file-name check fails on clang 19+ (Debian 13).
            import tempfile
            src = Path(tempfile.mkdtemp(prefix="asan-probe-")) / "probe.c"
            src.write_text(
                "#include <stddef.h>\n#include <stdint.h>\n"
                "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n)"
                "{(void)d;(void)n;return 0;}\n"
            )
            try:
                proc = subprocess.run(
                    ["clang", "-fsanitize=fuzzer,address", str(src),
                     "-o", str(src.with_suffix(""))],
                    capture_output=True, text=True, timeout=30,
                )
                return proc.returncode == 0
            except (OSError, subprocess.SubprocessError):
                return False
        return command_available(spec)
    for candidate in CAPABILITY_BINARIES.get(cap, []):
        if command_available(candidate):
            return True
    return cap not in CAPABILITY_BINARIES


def derive_from_yaml(workflows_dir):
    """Re-derive roles by parsing job blocks in the six workflow YAML files.

    Collects `runs-on` labels and `environment` per job (they appear in both
    orders across files), plus every sudoers-wrapper invocation flag.
    """
    roles, envs, wrapper_flags = {}, {}, set()
    unexpected = []
    files = sorted(workflows_dir.glob("*.yml")) if workflows_dir.is_dir() else []
    runs_re = re.compile(
        r"runs-on:\s*\[\s*self-hosted\s*,\s*linux\s*,\s*x64\s*,\s*([A-Za-z0-9_-]+)\s*\]")
    env_re = re.compile(r"^\s{4,}environment:\s*([A-Za-z0-9_-]+)")
    job_re = re.compile(r"^  ([A-Za-z0-9_-]+):\s*$")
    wrapper_re = re.compile(r"live-state-systemd\.sh\s+(--[A-Za-z0-9-]+)")
    for path in files:
        text = path.read_text(encoding="utf-8", errors="replace")
        for m in wrapper_re.finditer(text):
            wrapper_flags.add(m.group(1))
        jobs = {}
        current = None
        for line in text.splitlines():
            jm = job_re.match(line)
            if jm:
                current = jm.group(1)
                jobs[current] = {"labels": [], "envs": [], "files": []}
                continue
            if current is None:
                continue
            rm = runs_re.search(line)
            if rm:
                jobs[current]["labels"].append(BASE_LABELS + [rm.group(1)])
                if path.name not in jobs[current]["files"]:
                    jobs[current]["files"].append(path.name)
                continue
            em = env_re.search(line)
            if em:
                jobs[current]["envs"].append(em.group(1))
        for job, data in jobs.items():
            if not data["labels"]:
                continue
            for labels in data["labels"]:
                role = labels[-1]
                if role not in ("sessd-heavy", "trusted-only", "systemd-vm"):
                    unexpected.append({"file": path.name, "job": job, "role": role})
                r = roles.setdefault(role, {"labels": labels, "files": []})
                for f in data["files"]:
                    if f not in r["files"]:
                        r["files"].append(f)
                if not data["envs"]:
                    envs.setdefault(role, set()).add(None)
                for e in data["envs"]:
                    envs.setdefault(role, set()).add(e)
    return (roles, {k: sorted(v, key=lambda x: (x is None, x)) for k, v in envs.items()},
            sorted(wrapper_flags), [p.name for p in files], unexpected)


def images_for_role(role, manifest):
    if role != "systemd-vm":
        return []
    out = []
    for item in manifest.get("images", []):
        if isinstance(item, dict):
            if item.get("pulled") is False:  # gentoo/stage3:systemd is booted, not pulled
                continue
            value = item.get("image")
        else:
            value = item
        if value and not value.startswith("/"):  # skip qcow2 guest image path
            out.append(value)
    return out


def image_present(image):
    try:
        return subprocess.run(["podman", "image", "exists", image],
                              capture_output=True, text=True, timeout=20).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def locate_root():
    overrides = []
    if os.environ.get("ROOT"):
        overrides.append(Path(os.environ["ROOT"]).resolve())
    if os.environ.get("WORKFLOWS_DIR"):
        wd = Path(os.environ["WORKFLOWS_DIR"]).resolve()
        if (wd / "RUNNER-REQUIREMENTS.json").is_file():
            return wd.parent
    for cand in overrides + [Path.cwd(), SCRIPT_DIR] + list(Path.cwd().parents) + list(SCRIPT_DIR.parents):
        if (cand / ".github" / "workflows" / "RUNNER-REQUIREMENTS.json").is_file():
            return cand
    return None


def report_error(message):
    print(json.dumps({"tool": "verify-contract", "role": ROLE, "ok": False,
                      "errors": [message]}, indent=2, sort_keys=True))
    return 1


root = locate_root()
if root is None:
    sys.exit(report_error("RUNNER-REQUIREMENTS.json not found; pass --root"))
workflows_dir = (Path(os.environ["WORKFLOWS_DIR"]).resolve()
                 if os.environ.get("WORKFLOWS_DIR") else root / ".github" / "workflows")
manifest_path = workflows_dir / "RUNNER-REQUIREMENTS.json"
try:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
except (OSError, json.JSONDecodeError) as exc:
    sys.exit(report_error("cannot read manifest: %s" % exc))
role_cfg = manifest.get("roles", {}).get(ROLE)
if not role_cfg:
    sys.exit(report_error("role '%s' missing from manifest" % ROLE))

checks, errors = [], []


def add(name, ok, detail):
    checks.append({"check": name, "ok": bool(ok), "detail": detail})
    if not ok:
        errors.append("%s: %s" % (name, detail))


add("manifest.labels", role_cfg.get("labels") == EXPECTED_LABELS,
    {"expected": EXPECTED_LABELS, "found": role_cfg.get("labels")})
add("manifest.environment", role_cfg.get("environment") == EXPECTED_ENV,
    {"expected": EXPECTED_ENV, "found": role_cfg.get("environment")})

roles, envs, wrapper_flags, yaml_files, unexpected_roles = derive_from_yaml(workflows_dir)
if not yaml_files:
    add("yaml.workflows", False, "no *.yml found in %s" % workflows_dir)
else:
    y = roles.get(ROLE)
    if y is None:
        add("yaml.role_labels", False, "no runs-on label for role '%s'" % ROLE)
    else:
        add("yaml.role_labels", y["labels"] == EXPECTED_LABELS,
            {"expected": EXPECTED_LABELS, "found": y["labels"], "files": y["files"]})
        add("yaml.environment", envs.get(ROLE, []) == [EXPECTED_ENV],
            {"expected": [EXPECTED_ENV], "found": envs.get(ROLE, [])})
    add("yaml.no_unknown_roles", not unexpected_roles,
        "self-hosted jobs with roles not in manifest: %s" % unexpected_roles)
    for role_name in manifest.get("roles", {}):
        if role_name in ("github-hosted",):
            continue
        add("yaml.role_declared:%s" % role_name, role_name in roles,
            "manifest role must have a self-hosted runs-on in YAML")
    # Cross-check the sudoers wrapper: declared in JSON must be invoked in YAML.
    declared = set(manifest.get("sudoers_wrappers", []))
    for wrapper in declared:
        name = Path(wrapper).name
        invoked = any(name in Path(p).read_text(encoding="utf-8", errors="replace")
                      for p in workflows_dir.glob("*.yml"))
        add("yaml.wrapper:%s" % name, invoked and bool(wrapper_flags),
            "declared wrapper must be invoked with flags in workflow YAML")

for binary in COMMON_BINARIES:
    add("host.binary:%s" % binary, command_available(binary), "resolved on PATH")
for cap in role_cfg.get("capabilities", []):
    add("host.capability:%s" % cap, capability_ok(cap), "capability probe")
for image in images_for_role(ROLE, manifest):
    add("host.image:%s" % image, image_present(image), "podman image exists in root store")

try:
    free_gb = shutil.disk_usage("/").free / (1024 ** 3)
    required = role_cfg.get("disk_min_gb", 0)
    add("host.disk_min_gb", free_gb >= required,
        {"free_gb": round(free_gb, 1), "required_gb": required})
except OSError as exc:
    add("host.disk_min_gb", False, "cannot stat filesystem: %s" % exc)

print(json.dumps({
    "tool": "verify-contract",
    "schema_version": manifest.get("schema_version"),
    "role": ROLE,
    "environment": EXPECTED_ENV,
    "manifest": str(manifest_path),
    "workflows": yaml_files,
    "yaml_wrapper_flags": wrapper_flags,
    "ok": not errors,
    "checks": checks,
    "errors": errors,
}, indent=2, sort_keys=True))
sys.exit(0 if not errors else 1)
PY
