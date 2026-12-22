#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
set -euo pipefail

# Common bootstrap for ALL self-hosted GitHub Actions roles of sessd:
#   sessd-heavy | trusted-only | systemd-vm
#
# Role-specific toolchains, sudoers wrappers and container images are
# provisioned out of band. Inventory:
#   .github/workflows/RUNNER-REQUIREMENTS.json
#   docs/development/ci.md
#
# Provisioning does not register the runner: tokens are short-lived (1 hour),
# single-use and must be obtained at apply time by the operator from
#   GitHub repository / organisation
#     -> Settings -> Actions -> Runners -> "New self-hosted runner"
# See the registration notes below.

RUNNER_USER="git"
RUNNER_ROOT="/opt/actions-runner"
WRAPPERS_DIR="/usr/local/bin"
APT_DEPS=(curl jq git ca-certificates podman)

log() { printf '[bootstrap] %s\n' "$*"; }

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: this bootstrap must run as root (sudo bash ops/runners/bootstrap.sh)" >&2
  exit 1
fi

log "installing base packages: ${APT_DEPS[*]}"
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends "${APT_DEPS[@]}"

log "ensuring dedicated unprivileged runner user '${RUNNER_USER}'"
if ! id -u "${RUNNER_USER}" >/dev/null 2>&1; then
  useradd --create-home --shell /bin/bash --user-group "${RUNNER_USER}"
fi
# Deliberately NO blanket sudo for 'git'. Least privilege: the only permitted
# passwordless command is provisioned per role (systemd-vm sudoers wrapper).

log "creating runner directories"
install -d -m 0755 -o "${RUNNER_USER}" -g "${RUNNER_USER}" "${RUNNER_ROOT}"
install -d -m 0755 -o "${RUNNER_USER}" -g "${RUNNER_USER}" "${RUNNER_ROOT}/_work"
install -d -m 0755 "${WRAPPERS_DIR}"

log "applying baseline sysctl settings"
SYSCTL_CONF="/etc/sysctl.d/99-sessd-runner.conf"
cat > "${SYSCTL_CONF}" <<'EOF'
# Baseline tuned for self-hosted sessd runners.
fs.file-max = 1048576
fs.inotify.max_user_watches = 524288
net.ipv4.ip_local_port_range = 1024 65535
EOF
sysctl -p "${SYSCTL_CONF}" >/dev/null

# ---------------------------------------------------------------------------
# REGISTRATION - manual
#
# Tokens are short-lived (1 hour), single-use and must be obtained at apply time
# from GitHub (Settings -> Actions -> Runners -> "New self-hosted runner").
# NEVER hardcode a token in this file or commit it to version control.
#
# After installing the runner package into ${RUNNER_ROOT} as ${RUNNER_USER},
# register manually with the labels matching the target role (see JSON):
# (full command sequence is in ops/runners/README.md)
# ---------------------------------------------------------------------------
if [[ -n "${RUNNER_TOKEN:-}" ]]; then
  log "NOTE: RUNNER_TOKEN is set; this bootstrap does not consume it."
fi
log "SKIP registration: register manually as described in ops/runners/README.md."

log "bootstrap complete (role-specific provisioning still required)"
