#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Provisioning for the GitHub Actions self-hosted runner role "sessd-heavy".
#
# Served jobs (see .github/workflows/RUNNER-REQUIREMENTS.json):
#   ci-slow.yml  : audit-enabled, sanitizers, tsan, valgrind, coverage,
#                  fuzz-smoke, docs
#   fuzz-nightly.yml : fuzz (11 targets, 8h, >=200 GB free on /tmp)
#
# Labels: self-hosted, linux, x64, sessd-heavy (environment: self-hosted).
# Run as root.

set -euo pipefail

readonly SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly RUNNER_USER="${RUNNER_USER:-git}"
readonly TMP_REQUIRED_GB=200
readonly HOUSEKEEPING_FILE="/etc/cron.daily/sessd-runner-housekeeping"

log() { printf '[sessd-heavy] %s\n' "$*"; }
warn() { printf '[sessd-heavy] WARNING: %s\n' "$*" >&2; }
die() { printf '[sessd-heavy] ERROR: %s\n' "$*" >&2; exit 1; }

if [ "$(id -u)" -ne 0 ]; then
  die "must run as root (try: sudo $0)"
fi

# ---------------------------------------------------------------------------
# 1. Toolchain. ci-slow.yml jobs never call apt-get and fuzz-smoke MUST NOT,
#    so every binary below has to be present before the runner is registered.
# ---------------------------------------------------------------------------
install_packages() {
  local packages=(
    # Clang + clang-tidy + libFuzzer/ASan/UBSan/TSan runtimes. The versioned
    # libclang-rt package is resolved below, exactly like fuzz-nightly.yml.
    clang
    clang-tidy
    clang-format
    # Build system used by every ci-slow job.
    meson
    ninja-build
    gcc
    ccache
    # Sanitizer/analysis/test tools.
    valgrind
    gcovr
    doxygen
    # System libraries the project links against.
    libsqlite3-dev
    libjansson-dev
    libaudit-dev
    libpam0g-dev
    libpam-dev
    libsystemd-dev
    # Used by the docs and gate scripts (stdlib-only Python).
    python3
  )

  log "apt-get update"
  DEBIAN_FRONTEND=noninteractive apt-get update
  log "installing: ${packages[*]}"
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    "${packages[@]}"

  # Probe through the linker: clang resolves the versioned runtime name
  # itself (libclang_rt.asan-x86_64.a on clang 19+), so a literal
  # print-file-name check gives false negatives on Debian 13.
  asan_probe() {
    local src
    src="$(mktemp /tmp/asan-probe.XXXXXX.c)"
    printf '#include <stddef.h>\n#include <stdint.h>\nint LLVMFuzzerTestOneInput(const uint8_t *d, size_t n){(void)d;(void)n;return 0;}\n' >"$src"
    if clang -fsanitize=fuzzer,address "$src" -o "${src%.c}" >/dev/null 2>&1; then
      rm -f "$src" "${src%.c}"
      return 0
    fi
    rm -f "$src" "${src%.c}"
    return 1
  }
  if ! asan_probe; then
    local major
    major="$(clang -dumpversion | cut -d. -f1)"
    log "installing libclang-rt-${major}-dev for clang ${major}"
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      "libclang-rt-${major}-dev"
  fi
  asan_probe || die "ASan/libFuzzer runtime still missing after installing libclang-rt-<major>-dev"

  # gh is used by fuzz-nightly.yml to restore the grown corpus (GH_TOKEN comes
  # from the job env, not from this script). Not every distro ships it in apt.
  if apt-cache show gh >/dev/null 2>&1; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends gh
  else
    warn "gh CLI is not available in apt; install it from https://cli.github.com before running fuzz-nightly (corpus restore degrades to seed-only otherwise)"
  fi
}

# ---------------------------------------------------------------------------
# 2. Shared /tmp workspace. fuzz-smoke isolates corpora by GITHUB_RUN_ID under
#    /tmp/sessd-fuzz-*; the opencode scratch tree lives under /tmp/opencode.
#    Sticky bit keeps co-tenant runners from clobbering each other's files.
# ---------------------------------------------------------------------------
prepare_tmp() {
  log "preparing /tmp/opencode (mode 1777)"
  mkdir -p /tmp/opencode
  chmod 1777 /tmp/opencode
  if id "$RUNNER_USER" >/dev/null 2>&1; then
    chown "$RUNNER_USER":"$RUNNER_USER" /tmp/opencode
    log "/tmp/opencode owned by ${RUNNER_USER}"
  else
    warn "runner user '${RUNNER_USER}' does not exist yet; /tmp/opencode left world-writable"
  fi
}

# ---------------------------------------------------------------------------
# 3. cgroup v2 delegation for the fuzz-nightly resource cage.
#
#    fuzz-nightly.yml calls:
#      systemd-run --scope -p MemoryMax=4G -p CPUQuota=200% -- <harness>
#    (as root, or via passwordless sudo -n), falling back to plain timeout.
#    cgroup v2 + systemd PID 1 are host boot properties; verify and print the
#    host-side fix when wrong.
# ---------------------------------------------------------------------------
check_cgroup_v2() {
  if [ -e /sys/fs/cgroup/cgroup.controllers ]; then
    log "cgroup v2 unified hierarchy detected"
  else
    warn "cgroup v2 is not mounted; systemd-run --scope will fail on fuzz-nightly"
    warn "host-level fix: boot with systemd.unified_cgroup_hierarchy=1 (cgroup v2) and systemd as PID 1"
  fi

  # Optional for an unprivileged runner user: a systemd user@.service.d
  # drop-in with Delegate=yes plus a matching sudoers rule for systemd-run.
  # Granting that sudo rule is a security decision for the host owner.
}

# ---------------------------------------------------------------------------
# 4. Housekeeping. Self-hosted runners keep /tmp across jobs; prune stale
#    fuzz corpora and opencode scratch daily. -prune + -maxdepth 0 keeps the
#    find strictly at the top level (never descends into a live corpus).
# ---------------------------------------------------------------------------
install_housekeeping() {
  log "installing ${HOUSEKEEPING_FILE}"
  cat > "$HOUSEKEEPING_FILE" <<'EOF'
#!/bin/sh
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
# Daily prune of stale sessd-heavy scratch data on this runner.
# -prune keeps find from descending into the matched top-level directories;
# entries that no longer exist are ignored silently.
#
# NOTE: RUNNER-REQUIREMENTS.json records longer per-class retention
# (corpus 14d, crash 90d, quarantine 7d). The nightly uploads grown corpora
# and crash artifacts to Actions before this runs, so a 7d local prune does
# not lose data; raise the mtime below if long local replay is desired.
find /tmp/sessd-fuzz-* /tmp/opencode/sessd-* \
  -maxdepth 0 -prune -mtime +7 -exec rm -rf -- {} + 2>/dev/null || true
EOF
  chmod 0755 "$HOUSEKEEPING_FILE"
}

# ---------------------------------------------------------------------------
# 5. Disk preflight. fuzz-nightly hard-fails below 200 GB free on /tmp
#    (11 grown corpora + artifacts). Mirror its df/awk check here so an
#    under-provisioned host is caught during provisioning, not at 02:17.
# ---------------------------------------------------------------------------
check_disk() {
  local required_gb="${1:-$TMP_REQUIRED_GB}"
  local free_gb
  free_gb="$(df -BG /tmp | awk 'NR==2 {gsub(/G/, "", $4); print $4}')"
  case "$free_gb" in
    ''|*[!0-9]*) die "cannot determine free space on /tmp (df -BG /tmp)" ;;
  esac
  log "/tmp free: ${free_gb} GB (required >= ${required_gb} GB)"
  if [ "$free_gb" -lt "$required_gb" ]; then
    die "insufficient disk on /tmp: ${free_gb} GB free, need >=${required_gb} GB for the nightly corpora"
  fi
}

# ---------------------------------------------------------------------------
# 6. Runner registration. Print manual steps if bootstrap.sh is absent.
# ---------------------------------------------------------------------------
register_runner() {
  local bootstrap="$SCRIPT_DIR/../bootstrap.sh"
  local labels="self-hosted,linux,x64,sessd-heavy"
  if [ -f "$bootstrap" ]; then
    log "delegating registration to $bootstrap"
    bash "$bootstrap" register --labels "$labels"
    return
  fi

  cat <<EOF
$(printf '[sessd-heavy] bootstrap.sh not found; register manually:')

  cd \$HOME/actions-runner
  ./config.sh --url <REPO_OR_ORG_URL> \\
    --token \$RUNNER_TOKEN \\
    --name "<runner-name>" \\
    --labels ${labels} \\
    --work _work \\
    --unattended
  sudo ./svc.sh install ${RUNNER_USER}
  sudo ./svc.sh start

  RUNNER_TOKEN is a short-lived token from GitHub Settings -> Actions ->
  Runners -> New self-hosted runner. Keep it out of this script and out of logs.
EOF
}

main() {
  install_packages
  prepare_tmp
  check_cgroup_v2
  install_housekeeping
  check_disk "$TMP_REQUIRED_GB"
  register_runner
  log "sessd-heavy provisioning complete"
}

main "$@"
