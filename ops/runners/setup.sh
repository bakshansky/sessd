#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Unified provisioning dispatcher for GitHub Actions self-hosted runners.
#
#   setup.sh --role <sessd-heavy|trusted-only|systemd-vm> [--register] [--repo owner/repo]
#
# Runs the provisioning scripts in order:
#
#   1. bootstrap.sh base                         (shared base provisioning)
#   2. roles/<role>.sh                           (role-specific provisioning)
#   3. runner-service.sh register <role> <labels>  (only with --register)
#      runner-service.sh install_service           (only with --register)
#   4. verify-contract.sh <role>                 (if present)
#      check-provisioning.py                     (if present)
#
# Environment passed through to every child: GH_REPO, RUNNER_TOKEN.
# RUNNER_TOKEN is required only when --register is given.

set -euo pipefail

readonly SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly ROOT_DIR="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
readonly MANIFEST="$ROOT_DIR/.github/workflows/RUNNER-REQUIREMENTS.json"

ROLE=""
REGISTER=0
REPO="${GH_REPO:-}"

usage() {
  cat <<'EOF'
Usage: setup.sh --role <sessd-heavy|trusted-only|systemd-vm> [--register] [--repo owner/repo]

  --role ROLE     Self-hosted runner role to provision (validated against
                  .github/workflows/RUNNER-REQUIREMENTS.json).
  --register      Register the runner and install its service. Requires
                  RUNNER_TOKEN in the environment.
  --repo OWNER/REPO  Repository (or organisation) to register against.
                  Overrides GH_REPO from the environment.
  -h, --help      Show this help.

Environment:
  GH_REPO         Same as --repo; passed through to child scripts.
  RUNNER_TOKEN    Short-lived GitHub registration token; passed through to
                  child scripts. Required only with --register. Obtain it at
                  Settings -> Actions -> Runners -> New self-hosted runner.

Must be run as root.
EOF
}

die() {
  local msg="$*"
  printf '[setup] ERROR: %s\n' "$msg" >&2
  exit 1
}

# ---------------------------------------------------------------------------
# Argument parsing (before the root check so --help works for anyone).
# ---------------------------------------------------------------------------
while [ "$#" -gt 0 ]; do
  case "$1" in
    --role)
      [ "$#" -ge 2 ] || die "--role requires a value"
      ROLE="$2"
      shift 2
      ;;
    --role=*)
      ROLE="${1#--role=}"
      shift
      ;;
    --register)
      REGISTER=1
      shift
      ;;
    --repo)
      [ "$#" -ge 2 ] || die "--repo requires a value"
      REPO="$2"
      shift 2
      ;;
    --repo=*)
      REPO="${1#--repo=}"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown argument: $1 (try --help)"
      ;;
  esac
done

[ -n "$ROLE" ] || { usage >&2; die "--role is required"; }

if [ "$(id -u)" -ne 0 ]; then
  die "must run as root (try: sudo $0 --role $ROLE ...)"
fi

fail() {
  printf '[setup] ERROR: %s\n' "$*" >&2
  exit 1
}

run_step() {
  local name="$1"
  shift
  printf '[setup] ==> %s\n' "$name"
  "$@" || fail "step '$name' failed with exit code $?"
}

require_file() {
  local file="$1" step="$2"
  [ -f "$file" ] || fail "$step" "missing required script: $file"
}

skip_step() {
  printf '[setup] -- %s (skipped: %s)\n' "$1" "$2"
}

# ---------------------------------------------------------------------------
# 1. Validate role and read labels from the manifest (python3, stdlib only).
# ---------------------------------------------------------------------------
[ -f "$MANIFEST" ] || fail "validate-role" "manifest not found: $MANIFEST"

if ! LABELS="$(python3 - "$MANIFEST" "$ROLE" <<'PY'
import json, sys
manifest, role = sys.argv[1], sys.argv[2]
with open(manifest, encoding="utf-8") as fh:
    data = json.load(fh)
roles = data.get("roles", {})
self_hosted = sorted(r for r, v in roles.items() if isinstance(v, dict) and "labels" in v)
if role not in roles or role not in self_hosted:
    print("unknown or non-self-hosted role: %r; expected one of: %s"
          % (role, ", ".join(self_hosted) or "<none>"), file=sys.stderr)
    sys.exit(2)
labels = roles[role].get("labels")
if not isinstance(labels, list) or not labels or not all(isinstance(x, str) and x for x in labels):
    print("invalid labels for role %r in %s" % (role, manifest), file=sys.stderr)
    sys.exit(2)
print(",".join(labels))
PY
)"; then
  fail "validate-role" "role '$ROLE' is not a valid self-hosted role in $MANIFEST"
fi

# ---------------------------------------------------------------------------
# 2. Pass-through environment and --register preconditions.
# ---------------------------------------------------------------------------
if [ -n "$REPO" ]; then
  case "$REPO" in
    */*/*|*/|/*) fail "validate-repo" "invalid --repo value: '$REPO' (expected owner/repo)" ;;
  esac
fi
export GH_REPO="$REPO"
export RUNNER_TOKEN="${RUNNER_TOKEN:-}"

if [ "$REGISTER" -eq 1 ] && [ -z "$RUNNER_TOKEN" ]; then
  cat >&2 <<'EOF'
[setup] ERROR: --register requires a GitHub registration token in RUNNER_TOKEN.

Get a short-lived token in the web UI:
  Settings -> Actions -> Runners -> New self-hosted runner

Then re-run, e.g.:
  export RUNNER_TOKEN='<token>'
  sudo --preserve-env=RUNNER_TOKEN bash ops/runners/setup.sh \
    --role <role> --register --repo owner/repo

The token is passed through to child scripts only and is never stored in
this script.
EOF
  fail "check-token" "RUNNER_TOKEN is empty but --register was requested"
fi

# runner-service.sh exposes `install [ROLE]` as its CLI subcommand; some
# builds instead expose a literal `install_service`. Try the documented CLI
# first and only fall back when the command is unknown, so real failures are
# never swallowed.
install_service_step() {
  local svc="$1" role="$2" out rc
  if out="$(bash "$svc" install "$role" 2>&1)"; then
    printf '%s\n' "$out"
    return 0
  else
    rc=$?
  fi
  case "$out" in
    *"unknown command"*) bash "$svc" install_service ;;
    *) printf '%s\n' "$out" >&2; return "$rc" ;;
  esac
}

# ---------------------------------------------------------------------------
# 3. Apply provisioning in order.
# ---------------------------------------------------------------------------
readonly BOOTSTRAP="$SCRIPT_DIR/bootstrap.sh"
readonly ROLE_SCRIPT="$SCRIPT_DIR/roles/$ROLE.sh"
readonly RUNNER_SERVICE="$SCRIPT_DIR/runner-service.sh"

require_file "$BOOTSTRAP" "bootstrap-base"
run_step bootstrap-base bash "$BOOTSTRAP" base

require_file "$ROLE_SCRIPT" "role-$ROLE"
run_step "role-$ROLE" bash "$ROLE_SCRIPT"

if [ "$REGISTER" -eq 1 ]; then
  require_file "$RUNNER_SERVICE" "runner-service-register"
  run_step runner-service-register bash "$RUNNER_SERVICE" register "$ROLE" "$LABELS"
  run_step runner-service-install install_service_step "$RUNNER_SERVICE" "$ROLE"
else
  skip_step runner-service-register "no --register"
  skip_step runner-service-install "no --register"
fi

# ---------------------------------------------------------------------------
# 4. Contract / provisioning checks (optional hooks).
# ---------------------------------------------------------------------------
readonly VERIFY_CONTRACT="$SCRIPT_DIR/verify-contract.sh"
readonly CHECK_PROVISIONING="$SCRIPT_DIR/check-provisioning.py"

if [ -f "$VERIFY_CONTRACT" ]; then
  run_step verify-contract python3 "$VERIFY_CONTRACT" "$ROLE"
else
  skip_step verify-contract "script not present: $VERIFY_CONTRACT"
fi

if [ -f "$CHECK_PROVISIONING" ]; then
  run_step check-provisioning python3 "$CHECK_PROVISIONING"
else
  skip_step check-provisioning "script not present: $CHECK_PROVISIONING"
fi

printf '[setup] OK: role %s provisioned\n' "$ROLE"
