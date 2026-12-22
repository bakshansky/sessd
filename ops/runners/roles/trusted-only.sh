#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Provision the `trusted-only` self-hosted runner role.
#
# Role contract (sources:
#   .github/workflows/RUNNER-REQUIREMENTS.json -> roles.trusted-only
#   .github/workflows/ci-slow.yml -> rootful, pam-rootful, performance,
#                                    pam-latency)
#   labels          : self-hosted, linux, x64, trusted-only
#   environment     : trusted-only
#   jobs            : rootful, pam-rootful, performance, pam-latency
#   needs_root      : true   (the job process itself is uid 0)
#   needs_systemd   : false  (NOT systemd PID 1; systemd-privileges always SKIPs)
#   sudoers_wrapper : ""     (no sudo helper in this role)
#   shared state    : /etc/pam.d/su, user sessdtest
#
# Run once per host as root. Re-running is safe: the su backup is kept on the
# first run and packages/users are created only when missing.
set -euo pipefail

ROLE="trusted-only"
RUNNER_LABELS="self-hosted,linux,x64,trusted-only"
RUNNER_ENV="trusted-only"
RUNNER_USER="git"
TEST_USER="sessdtest"
PAM_DIR="/etc/pam.d"
PAM_SU="${PAM_DIR}/su"
PAM_SU_BACKUP="${PAM_SU}.sessd-trusted-only.bak"
READY_JSON="${READY_JSON:-/etc/sessd/trusted-only-ready.json}"

log()  { printf '[trusted-only] %s\n' "$*"; }
warn() { printf '[trusted-only] WARNING: %s\n' "$*" >&2; }
die()  { printf '[trusted-only] ERROR: %s\n' "$*" >&2; exit 1; }

# --- 0. root check ----------------------------------------------------------
# Every trusted-only job declares needs_root=true: PAM, netlink and PID
# namespace operations are performed by the job process itself, as uid 0.
[ "$(id -u)" -eq 0 ] || die "must be run as root (uid 0), got uid $(id -u)"
UID0=true
log "running as uid 0"

# --- 1. packages ------------------------------------------------------------
# Build toolchain + headers (sqlite3, jansson, audit, systemd backends) and PAM
# (libpam0g-dev for pam_sessd.so, modules/runtime for services). Netlink:
# iproute2 (ip/ss). PID namespaces: util-linux (unshare). Diagnostics: strace,
# libcap2-bin (capsh). Last line: real PAM services (sshd, login, cron, su)
# and helpers (sshpass, expect) exercised by pam_rootful.sh.
APT_PACKAGES=(
  build-essential meson ninja-build python3 pkg-config
  libsqlite3-dev libjansson-dev libaudit-dev libsystemd-dev
  libpam0g-dev libpam-modules libpam-runtime
  iproute2 util-linux libcap2-bin strace
  openssh-server sshpass expect cron login passwd
)
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends "${APT_PACKAGES[@]}"
log "installed packages: ${APT_PACKAGES[*]}"

# --- 2. runner user and privilege model -------------------------------------
# The runner user owns checkout/work directories but gets no blanket sudo.
# All four trusted-only jobs declare needs_root=true, needs_systemd=false and
# sudoers_wrapper="" in runner-meta.json: the job process runs as uid 0.
if ! id "$RUNNER_USER" >/dev/null 2>&1; then
  useradd -m -s /bin/bash "$RUNNER_USER"
  log "created runner user $RUNNER_USER"
else
  log "runner user $RUNNER_USER already present"
fi

# Two supported ways to run the service -- pick exactly ONE:
#
#   (A) RECOMMENDED: run the runner service itself as root (uid 0). Jobs
#       inherit uid 0, no sudoers entry is needed, and sudoers_wrapper stays
#       "" exactly as the job metadata declares. Install/start the service
#       under root, e.g.:
#           ./svc.sh install root && ./svc.sh start
#       (or equivalent for the chosen runner flavor).
#
#   (B) ALTERNATIVE: run the service as the unprivileged `git` user and wrap
#       only the trusted job payload in `sudo -n` via a single, tightly
#       allow-listed helper script. If this path is chosen, the helper must be
#       the ONLY sudoers rule (mirroring the systemd-vm role's
#       /usr/local/bin/live-state-systemd.sh pattern) -- never blanket sudo.
#       This role leaves sudoers_wrapper="" and provisions no such helper.
#
# No sudoers drop-in is created by this script. If a previous configuration
# left a blanket rule for "$RUNNER_USER", remove it out of band.
log "privilege model: runner runs as root (option A); no sudoers rule added"

# --- 3. PAM prerequisites (pam-authfail-stack / pam-rootful) -----------------
# pam_authfail_stack.sh writes throwaway services under a private PAM_CONFDIR;
# it needs libpam, the built pam_sessd.so and a system pam_permit.so.
# /etc/pam.d/su is shared state: pam_rootful.sh rewrites su/sshd/login/cron
# during a run and restores them from its own temp backup, so keep a host-level
# backup of su as a safety net between runs.
[ -d "$PAM_DIR" ] || die "$PAM_DIR is missing (PAM runtime not installed?)"
chmod u+w "$PAM_DIR"
if ! id "$TEST_USER" >/dev/null 2>&1; then
  useradd -m -s /bin/bash "$TEST_USER"
  log "created test user $TEST_USER"
else
  log "test user $TEST_USER already present"
fi
if [ -f "$PAM_SU" ] && [ ! -f "$PAM_SU_BACKUP" ]; then
  cp -a "$PAM_SU" "$PAM_SU_BACKUP"
  log "backed up $PAM_SU -> $PAM_SU_BACKUP"
elif [ -f "$PAM_SU_BACKUP" ]; then
  log "existing su backup kept: $PAM_SU_BACKUP"
else
  warn "$PAM_SU does not exist; pam-rootful will need it installed"
fi

PAM_READY=false
if [ -d "$PAM_DIR" ] && [ -f "$PAM_SU_BACKUP" ] && id "$TEST_USER" >/dev/null 2>&1; then
  PAM_READY=true
fi

# --- 4. CAP_NET_ADMIN -----------------------------------------------------
# The netlink test (test-pid-monitor-netlink) is mandatory on this role and
# SKIPs when CAP_NET_ADMIN is missing. capsh --print lists it as
# "cap_net_admin"; grep case-insensitively so both print styles are accepted.
CAP_NET_ADMIN=false
if command -v capsh >/dev/null 2>&1; then
  CAP_OUTPUT=$(capsh --print 2>/dev/null || true)
  # here-string avoids SIGPIPE under pipefail when grep -q exits early.
  if grep -qi 'cap_net_admin' <<<"$CAP_OUTPUT"; then
    CAP_NET_ADMIN=true
    log "capsh reports cap_net_admin present"
  else
    warn "cap_net_admin not visible to capsh; netlink test will SKIP/fail"
  fi
else
  warn "capsh not available (libcap2-bin should provide it); CAP_NET_ADMIN unverified"
fi

# --- 5. registration --------------------------------------------------------
# Registration is left to the operator. Provide RUNNER_TOKEN in the environment;
# the token is never echoed or written to the readiness file. Register with the
# environment "trusted-only" and the labels below so only trusted jobs land
# here. For option (A) above, install/start the service as root; for option (B)
# configure the single sudoers helper instead.
if [ -n "${RUNNER_TOKEN:-}" ]; then
  log "RUNNER_TOKEN is set; register the runner manually"
  log "  labels: $RUNNER_LABELS"
  log "  environment: $RUNNER_ENV"
  # Example for an actions runner installed under root:
  #   ./config.sh --url "$RUNNER_URL" --token "$RUNNER_TOKEN" \
  #     --name "$RUNNER_NAME" --labels "$RUNNER_LABELS" \
  #     --work "$RUNNER_WORKDIR" --unattended --replace
  #   ./svc.sh install root && ./svc.sh start
else
  log "RUNNER_TOKEN not set: registration skipped"
fi

# --- 6. readiness -----------------------------------------------------------
OK=false
if [ "$UID0" = true ] && [ "$CAP_NET_ADMIN" = true ] && [ "$PAM_READY" = true ]; then
  OK=true
fi
mkdir -p "$(dirname "$READY_JSON")"
ROLE="$ROLE" UID0="$UID0" CAP_NET_ADMIN="$CAP_NET_ADMIN" \
PAM_READY="$PAM_READY" OK="$OK" READY_JSON="$READY_JSON" python3 - <<'PY'
import json
import os
from pathlib import Path

def boolean(name):
    return os.environ[name] == "true"

document = {
    "role": os.environ["ROLE"],
    "uid0": boolean("UID0"),
    "cap_net_admin": boolean("CAP_NET_ADMIN"),
    "pam_ready": boolean("PAM_READY"),
    "ok": boolean("OK"),
}
rendered = json.dumps(document, indent=2, sort_keys=True) + "\n"
Path(os.environ["READY_JSON"]).write_text(rendered, encoding="utf-8")
print(rendered, end="")
PY
log "wrote $READY_JSON"

if [ "$OK" != true ]; then
  die "trusted-only role is not ready; see $READY_JSON (uid0=$UID0 cap_net_admin=$CAP_NET_ADMIN pam_ready=$PAM_READY)"
fi
log "trusted-only role ready"
