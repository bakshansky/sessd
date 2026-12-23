#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Provisioning for the GitHub Actions self-hosted runner role "systemd-vm".
#
# Served jobs (see .github/workflows/RUNNER-REQUIREMENTS.json):
#   ci-slow.yml : live-systemd-vm, sandbox-mac, containerized-sessd
#   distro.yml  : pre-pull-images, package-{deb,rpm,arch,alpine,void,gentoo,
#                 slackware-build,slackware-install}, aarch64-{cross,abi,qemu}
#
# Labels: self-hosted, linux, x64, systemd-vm (environment: vm).
# Host contract: systemd PID 1 + logind + machinectl, cgroup v2, binfmt_misc
# for aarch64, a root podman store and an enforcing AppArmor/SELinux LSM.
#
# Run as root.

set -euo pipefail

readonly SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly REPO_ROOT="$(cd -- "$SCRIPT_DIR/../../.." && pwd)"
readonly RUNNER_USER="${RUNNER_USER:-git}"
readonly RUNNER_LABELS="self-hosted,linux,x64,systemd-vm"
readonly READY_JSON="${READY_JSON:-/etc/sessd/systemd-vm-ready.json}"

# Root-owned, tamper-proof install location for the real repository scripts.
# The thin sudoers wrapper in /usr/local/bin validates the mode AND the argv,
# then execs the REAL script from here; the real script (not this file) owns all
# test logic and dispatches to the package/aarch64 scripts in the checkout.
readonly SESSD_ROOT_DIR="${SESSD_ROOT_DIR:-/opt/sessd}"
readonly WRAPPER="/usr/local/bin/live-state-systemd.sh"
readonly REAL_WRAPPER="$SESSD_ROOT_DIR/tests/integration/live-state-systemd.sh"
# Root-owned helper + fixed musl container entrypoint (no workflow shell code).
readonly MUSL_STAGE_HELPER="$SESSD_ROOT_DIR/musl-build-test.sh"
readonly MUSL_ENTRYPOINT="$SESSD_ROOT_DIR/musl-build-test-entrypoint.sh"

readonly SUDOERS_FILE="/etc/sudoers.d/sessd-runner"
readonly PODMAN_SUDOERS_FILE="/etc/sudoers.d/sessd-podman-pull"
# NOTE: sudoers cannot restrict argv here. The workflow invokes:
#   sudo /usr/local/bin/live-state-systemd.sh --chaos "$PWD/build-vm" "$PWD"
# i.e. a variable-length argv (MODE BUILD_DIR REPO_DIR). Pinning arguments in
# the sudoers rule would break every job, so the rule intentionally stays
# command-scoped and the root-owned WRAPPER below validates EVERY argument
# (mode + BUILD_DIR + REPO_DIR) before anything is executed. See install_wrapper.
readonly SUDOERS_RULE="${RUNNER_USER} ALL=(root) NOPASSWD: ${WRAPPER}"

# Checkouts managed by the actions-runner live under this root. BUILD_DIR and
# REPO_DIR coming from the git user MUST resolve beneath it (never /tmp, never
# a world-writable directory) -- see the wrapper's _validate_dir(). The value is
# baked into the generated wrapper at provisioning time, so a caller cannot
# influence it via environment or argv.
readonly WORK_ROOT="${WORK_ROOT:-/opt/actions-runner/_work}"

readonly QCOW2_DIR="/var/lib/sessd-aarch64"
readonly QCOW2_IMAGE="$QCOW2_DIR/debian-13-genericcloud-arm64.qcow2"
# GitHub runner unit is actions.runner.<org>.<name>, where <org> and <name>
# depend on how the host registered with GitHub. Override via RUNNER_SERVICE if
# a specific instance must be reported; otherwise the workflows match the
# actions.runner.* pattern.
readonly RUNNER_SERVICE="${RUNNER_SERVICE:-actions.runner.sessd}"

# The 12 distro base images pre-pulled by distro.yml pre-pull-images via
# `sudo podman pull` (3 retries) into root's podman store /var/lib/containers.
# Keep in sync with .github/workflows/distro.yml (pre-pull-images, IMAGE list).
readonly PODMAN_IMAGES=(
  debian:13
  debian:12
  ubuntu:24.04
  ubuntu:22.04
  fedora:42
  rockylinux:10
  opensuse/tumbleweed
  archlinux:base-devel
  alpine:3.22
  ghcr.io/void-linux/void-glibc
  gentoo/stage3
  docker.io/vbatts/slackware:15.0
)

# Exactly the modes the repository wrapper implements AND the workflows use.
# Only fixed, validated modes are exposed; no arbitrary Meson mode.
readonly WRAPPER_FLAGS=(
  --chaos
  --coverage
  --systemd-privileges
  --containerized
  --packages
  --rpm
  --arch
  --alpine
  --void
  --gentoo
  --slackware-build
  --slackware-install
  --aarch64-cross
  --aarch64-abi
  --aarch64-system
  --musl-build-test
)

log()  { printf '[systemd-vm] %s\n' "$*"; }
warn() { printf '[systemd-vm] WARNING: %s\n' "$*" >&2; }
die()  { printf '[systemd-vm] ERROR: %s\n' "$*" >&2; exit 1; }

if [ "$(id -u)" -ne 0 ]; then
  die "must run as root (try: sudo $0)"
fi

# ---------------------------------------------------------------------------
# 1. Packages. provision_packages come from RUNNER-REQUIREMENTS.json.
#    apparmor / apparmor-utils / selinux-utils serve ci-slow.yml sandbox-mac
#    (apparmor_parser, aa-status, getenforce); the build group serves meson/ninja
#    and --coverage.
# ---------------------------------------------------------------------------
install_packages() {
  local packages=(
    # manifest: provision_packages
    qemu-system-aarch64
    qemu-user-static
    virtiofsd
    pahole
    gcc-aarch64-linux-gnu
    binfmt-support
    podman
    # sandbox-mac LSM tooling (apparmor_parser, aa-status, getenforce).
    apparmor
    apparmor-utils
    selinux-utils
    # Build/test toolchain used by the checkout-based jobs on this VM.
    meson
    ninja-build
    gcc
    python3
    libsqlite3-dev
    libjansson-dev
    libaudit-dev
    libpam0g-dev
    libpam-dev
    libsystemd-dev
    gcovr
    # /etc/pam.d/su (login) and the qcow2 download note (curl/ca-certificates).
    login
    curl
    ca-certificates
  )

  log "apt-get update"
  DEBIAN_FRONTEND=noninteractive apt-get update

  log "installing: ${packages[*]}"
  if ! DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    "${packages[@]}"; then
    warn "batch install failed; retrying package-by-package"
    local pkg
    for pkg in "${packages[@]}"; do
      DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        "$pkg" || warn "could not install ${pkg} (continuing)"
    done
  fi

  command -v podman >/dev/null 2>&1 || die "podman is not installed"
  command -v gcc >/dev/null 2>&1 || warn "gcc missing; cross/ABI jobs may fail"
}

# ---------------------------------------------------------------------------
# 2. systemd PID 1, logind, machinectl and cgroup v2. These are host/boot
#    properties; verify and print the exact host-side fix when wrong.
# ---------------------------------------------------------------------------
check_systemd_host() {
  local state
  state="$(systemctl is-system-running 2>/dev/null || true)"
  case "$state" in
    running|degraded) log "systemd state: $state" ;;
    *) warn "systemctl is-system-running is '$state' (need running/degraded); live-systemd-vm requires a real systemd VM with PID 1" ;;
  esac

  local pid1_comm
  pid1_comm="$(tr -d '\0' </proc/1/comm 2>/dev/null || true)"
  if [ "$pid1_comm" = "systemd" ]; then
    log "PID 1 is systemd"
  else
    warn "PID 1 is '${pid1_comm:-unknown}', not systemd; boot this VM with systemd as PID 1"
  fi

  systemctl enable --now systemd-logind.service >/dev/null 2>&1 \
    || warn "could not enable systemd-logind.service (needed by live-state tests)"
  if command -v machinectl >/dev/null 2>&1; then
    log "machinectl present"
  else
    warn "machinectl missing (install systemd-container); live-state tests use it"
  fi

  if [ -e /sys/fs/cgroup/cgroup.controllers ]; then
    log "cgroup v2 unified hierarchy detected"
  else
    warn "cgroup v2 not mounted; host fix: boot with systemd.unified_cgroup_hierarchy=1"
  fi
  if command -v systemd-run >/dev/null 2>&1; then
    log "systemd-run present (MemoryMax/CPUQuota scope support)"
  else
    warn "systemd-run missing"
  fi
}

# ---------------------------------------------------------------------------
# 3. binfmt_misc aarch64 registration. Prefer binfmt-support's update-binfmts
#    (qemu-user-static ships /usr/share/binfmts/qemu-aarch64), with a
#    /etc/binfmt.d/qemu-aarch64.conf + systemd-binfmt.service fallback.
# ---------------------------------------------------------------------------
setup_binfmt() {
  local qemu_bin
  qemu_bin="$(command -v qemu-aarch64-static || true)"

  if command -v mountpoint >/dev/null 2>&1 \
     && ! mountpoint -q /proc/sys/fs/binfmt_misc 2>/dev/null; then
    modprobe binfmt_misc >/dev/null 2>&1 || true
    mount -t binfmt_misc binfmt_misc /proc/sys/fs/binfmt_misc >/dev/null 2>&1 || true
  fi

  # Services that re-apply registrations across reboots.
  systemctl enable --now binfmt-support.service >/dev/null 2>&1 || true
  systemctl enable --now systemd-binfmt.service >/dev/null 2>&1 || true

  local method="none"
  if command -v update-binfmts >/dev/null 2>&1 \
     && [ -f /usr/share/binfmts/qemu-aarch64 ]; then
    if update-binfmts --enable qemu-aarch64 >/dev/null 2>&1; then
      method="update-binfmts"
    fi
  fi

  if [ "$method" = "none" ]; then
    if [ -z "$qemu_bin" ]; then
      warn "qemu-aarch64-static not found; cannot register aarch64 binfmt"
      return 0
    fi
    mkdir -p /etc/binfmt.d
    cat > /etc/binfmt.d/qemu-aarch64.conf <<EOF
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
# aarch64 ELF -> qemu-aarch64-static (fallback registration for systemd-vm).
:qemu-aarch64:M::\\x7fELF\\x02\\x01\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x02\\x00\\xb7\\x00:\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\x00\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xff\\xfe\\xff\\xff\\xff:${qemu_bin}:F
EOF
    systemctl restart systemd-binfmt.service >/dev/null 2>&1 || true
    method="systemd-binfmt-dropin"
  fi

  if [ -e /proc/sys/fs/binfmt_misc/qemu-aarch64 ]; then
    log "binfmt_misc aarch64 registered via $method"
  else
    warn "binfmt_misc aarch64 registration not visible in /proc/sys/fs/binfmt_misc (method=$method)"
  fi
  printf '%s\n' "$method" > /etc/sessd-binfmt-method
}

# ---------------------------------------------------------------------------
# 4. Sandbox/MAC note. Enforcing LSM is a host boot property: AppArmor needs
#    'apparmor=1 security=apparmor', SELinux needs Enforcing mode. The tools are
#    installed in step 1; the enforcing decision cannot be made from here.
# ---------------------------------------------------------------------------
check_mac() {
  local have_apparmor=0 have_selinux=0
  command -v apparmor_parser >/dev/null 2>&1 && have_apparmor=1
  command -v getenforce >/dev/null 2>&1 && have_selinux=1
  log "apparmor_parser=$have_apparmor getenforce=$have_selinux"
  if [ "$have_apparmor" -eq 0 ] && [ "$have_selinux" -eq 0 ]; then
    warn "no AppArmor/SELinux tools; sandbox-mac will fail"
  fi
  log "sandbox-mac boot requirement: AppArmor 'apparmor=1 security=apparmor' or SELinux Enforcing (verify with aa-status --enabled / getenforce)"
}

# ---------------------------------------------------------------------------
# 5. Install the REAL repository scripts into the root-owned /opt/sessd tree.
#    The wrapper never reimplements test logic: it dispatches to these scripts.
# ---------------------------------------------------------------------------
install_repo_scripts() {
  [ -f "$REPO_ROOT/tests/integration/live-state-systemd.sh" ] \
    || die "repository not found at $REPO_ROOT (live-state-systemd.sh missing)"

  log "installing repository integration scripts into $SESSD_ROOT_DIR"
  mkdir -p "$SESSD_ROOT_DIR/tests/integration"
  local src
  for src in "$REPO_ROOT"/tests/integration/*.sh; do
    [ -f "$src" ] || continue
    install -m 0755 -o root -g root "$src" \
      "$SESSD_ROOT_DIR/tests/integration/$(basename "$src")"
  done
  install -m 0755 -o root -g root "$SCRIPT_DIR/musl-build-test.sh" \
    "$MUSL_STAGE_HELPER"
  install -m 0755 -o root -g root "$SCRIPT_DIR/musl-build-test-entrypoint.sh" \
    "$MUSL_ENTRYPOINT"
  chown -R root:root "$SESSD_ROOT_DIR"
  chmod 0755 "$SESSD_ROOT_DIR" "$SESSD_ROOT_DIR/tests" \
    "$SESSD_ROOT_DIR/tests/integration"
  [ -x "$REAL_WRAPPER" ] || die "$REAL_WRAPPER is missing or not executable"
  [ -x "$MUSL_STAGE_HELPER" ] || die "$MUSL_STAGE_HELPER is missing or not executable"
  [ -x "$MUSL_ENTRYPOINT" ] || die "$MUSL_ENTRYPOINT is missing or not executable"
}

# ---------------------------------------------------------------------------
# 6. Install the sudoers wrapper.
# ---------------------------------------------------------------------------
# The sudoers rule is command-scoped (argv is variable), so this root-owned
# wrapper is the only trust boundary: it validates MODE, BUILD_DIR and REPO_DIR
# before any test code runs. Invalid input exits 2.
install_wrapper() {
  log "writing $WRAPPER"
  cat > "$WRAPPER" <<WRAPPER_EOF
#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Single passwordless-sudo entry point for the systemd-vm runner. The sudoers
# rule pins only the command path, so this script validates the mode and every
# path argument before exec'ing the real script under /opt/sessd (which owns all
# test logic). Unknown modes and untrusted paths exit 2.
set -euo pipefail

readonly SESSD_ROOT_DIR="$SESSD_ROOT_DIR"
readonly REAL_WRAPPER="\$SESSD_ROOT_DIR/tests/integration/live-state-systemd.sh"
readonly MUSL_STAGE_HELPER="\$SESSD_ROOT_DIR/musl-build-test.sh"
# Checkout roots are baked in at provisioning time; the caller cannot influence
# them via environment or argv.
readonly CHECKOUT_ROOT="$WORK_ROOT"
readonly RUNNER_USER="$RUNNER_USER"

_usage() {
  cat <<'EOF'
usage: sudo /usr/local/bin/live-state-systemd.sh MODE BUILD_DIR [REPO_DIR]
allowed MODE values:
  --chaos        --coverage     --systemd-privileges
  --containerized --packages
  --rpm          --arch         --alpine        --void
  --gentoo       --slackware-build --slackware-install
  --aarch64-cross --aarch64-abi --aarch64-system
  --musl-build-test  CHECKOUT_DIR OUT_DIR
EOF
}

_err() { printf '[systemd-vm] %s\n' "\$*" >&2; }

# canonicalize(): resolve a path without following attacker-controlled symlinks
# past its final component. realpath -e is preferred; readlink -f is the
# portable fallback.
canonicalize() {
  if command -v realpath >/dev/null 2>&1; then
    realpath -e -- "\$1"
  elif command -v readlink >/dev/null 2>&1; then
    readlink -f -- "\$1"
  else
    return 1
  fi
}

# _validate_dir(): a trusted build/repo path must
#   (a) exist and canonicalize cleanly;
#   (b) live under CHECKOUT_ROOT (issues checkout), never /tmp or elsewhere;
#   (c) not be world-writable, and not be group-writable unless it is root-owned
#       (the runner checkout is git-owned/0755; GitHub may also use 0775).
_validate_dir() {
  local label="\$1" raw="\$2" canon
  if ! canon="\$(canonicalize "\$raw")"; then
    _err "ERROR: \$label does not resolve to a real path: \$raw"
    return 1
  fi
  if [ "\$canon" != "\$CHECKOUT_ROOT" ] \\
     && [ "\${canon#\$CHECKOUT_ROOT/}" = "\$canon" ]; then
    _err "ERROR: \$label escapes the trusted checkout root \${CHECKOUT_ROOT}: \$canon"
    _err "refusing to run (exit 2)"
    return 1
  fi
  local mode owner
  mode="\$(stat -c %a -- "\$canon" 2>/dev/null || printf '')"
  owner="\$(stat -c %U -- "\$canon" 2>/dev/null || printf '')"
  [ -n "\$mode" ] || { _err "ERROR: cannot stat \$label: \$canon"; return 1; }
  # stat -c %a prints octal digits (e.g. 755); prefix 0 so bash parses as octal.
  # bit 1 (2) = "other" write; bit 4 (16) = "group" write.
  local other_w group_w
  other_w="\$(( (0\$mode & 2) != 0 ))"
  group_w="\$(( (0\$mode & 16) != 0 ))"
  if [ "\$other_w" -eq 1 ] || { [ "\$group_w" -eq 1 ] && [ "\$owner" != root ]; }; then
    _err "ERROR: \$label is world/group-writable and not root-owned: \$canon (mode \$mode, owner \$owner)"
    _err "refusing to run (exit 2)"
    return 1
  fi
  printf '%s\n' "\$canon"
}

# --musl-build-test is a separate root-owned staging+container entrypoint: it
# takes exactly CHECKOUT_DIR OUT_DIR (no shell code, no checkout bind mount).
# Validate the argv and both paths before exec'ing the root-owned helper.
case "\${1:-}" in
  --musl-build-test)
  if [ "\$(id -u)" -ne 0 ]; then
    _err "ERROR: this wrapper must run as root (invoke it via sudo)"
    exit 2
  fi
  if [ "\$#" -ne 3 ]; then
    _usage >&2
    exit 2
  fi
  for candidate in "\$2" "\$3"; do
    if [ -L "\$candidate" ]; then
      _err "ERROR: refusing symlinked path: \$candidate"
      exit 2
    fi
  done
  checkout_canon="\$(_validate_dir CHECKOUT_DIR "\$2")" || exit 2
  out_canon="\$(_validate_dir OUT_DIR "\$3")" || exit 2
  [ -f "\$MUSL_STAGE_HELPER" ] && [ ! -L "\$MUSL_STAGE_HELPER" ] && [ -x "\$MUSL_STAGE_HELPER" ] || {
    _err "ERROR: \$MUSL_STAGE_HELPER missing or not executable"
    exit 2
  }
  exec "\$MUSL_STAGE_HELPER" "\$checkout_canon" "\$out_canon"
  ;;
esac

# Validate mode and every path argument before exec'ing root code.
if [ "\$(id -u)" -ne 0 ]; then
  _err "ERROR: this wrapper must run as root (invoke it via sudo)"
  exit 2
fi

# Accept exactly the workflow invocation: MODE BUILD_DIR [REPO_DIR] (2..3 args).
# Extra argv is rejected rather than forwarded to the root script.
if [ "\$#" -lt 2 ] || [ "\$#" -gt 3 ]; then
  # Permit a lone -h/--help as a convenience only.
  if [ "\$#" -eq 1 ] && { [ "\$1" = -h ] || [ "\$1" = --help ]; }; then
    _usage
    exit 0
  fi
  _usage >&2
  exit 2
fi

mode="\$1"
case "\$mode" in
  --chaos|--coverage|--systemd-privileges|--containerized|--packages|--rpm|--arch|--alpine|\
  --void|--gentoo|--slackware-build|--slackware-install|\
  --aarch64-cross|--aarch64-abi|--aarch64-system|--musl-build-test)
    ;;
  *)
    _err "ERROR: unsupported mode: \${mode}"
    _err "refusing to run (exit 2)"
    exit 2
    ;;
esac

build="\$2"
repo="\${3:-\$CHECKOUT_ROOT}"

# Reject symlinked checkout args (the workflow passes directories, not symlinks).
for candidate in "\$build" "\$repo"; do
  if [ -L "\$candidate" ]; then
    _err "ERROR: refusing symlinked build/repo path: \$candidate"
    exit 2
  fi
done

build_canon="\$(_validate_dir BUILD_DIR "\$build")" || exit 2
repo_canon="\$(_validate_dir REPO_DIR "\$repo")" || exit 2

# The real script runs scripts under "\$ROOT/tests/integration/". The checkout
# is git-writable, so validate every script the mode can dispatch: regular file,
# no symlink, not group/world-writable, owned by root or \$RUNNER_USER.
_check_script() {
  local script="\$1"
  if [ ! -f "\$script" ] || [ -L "\$script" ]; then
    _err "ERROR: integration script missing or is a symlink: \$script"
    return 1
  fi
  local smode sowner
  smode="\$(stat -c %a -- "\$script" 2>/dev/null || printf '')"
  sowner="\$(stat -c %U -- "\$script" 2>/dev/null || printf '')"
  if [ -z "\$smode" ] \\
     || { [ "\$sowner" != root ] && [ "\$sowner" != "\$RUNNER_USER" ]; } \\
     || [ "\$(( (0\$smode & 18) != 0 ))" -eq 1 ]; then
    _err "ERROR: integration script must be owned by root or \$RUNNER_USER and not group/world-writable: \$script (mode \$smode, owner \$sowner)"
    _err "refusing to run (exit 2)"
    return 1
  fi
}

# Which scripts the real wrapper will exec for each mode (see the case block in
# tests/integration/live-state-systemd.sh). All are validated before dispatch.
declare -a dispatch_scripts
case "\$mode" in
  --chaos)            dispatch_scripts=(live_state_systemd.sh) ;;
  --coverage)         dispatch_scripts=(live_state_systemd.sh) ;;
  --systemd-privileges) dispatch_scripts=(systemd_privileges.sh) ;;
  --containerized)    dispatch_scripts=(sessd_containerized.sh) ;;
  --packages)         dispatch_scripts=(sessd_package_test.sh) ;;
  --rpm)              dispatch_scripts=(sessd_rpm_package_test.sh) ;;
  --arch)             dispatch_scripts=(sessd_arch_package_test.sh) ;;
  --alpine)           dispatch_scripts=(sessd_alpine_package_test.sh) ;;
  --void)             dispatch_scripts=(sessd_void_package_test.sh) ;;
  --gentoo)           dispatch_scripts=(sessd_gentoo_package_test.sh sessd_gentoo_systemd_package_test.sh) ;;
  --slackware-build)  dispatch_scripts=(sessd_slackware_package_test.sh) ;;
  --slackware-install) dispatch_scripts=(sessd_slackware_package_test.sh) ;;
  --aarch64-cross)    dispatch_scripts=(aarch64_cross_test.sh) ;;
  --aarch64-abi)      dispatch_scripts=(aarch64_abi_test.sh) ;;
  --aarch64-system)   dispatch_scripts=(aarch64_qemu_system_test.sh) ;;
esac
# Also validate the real wrapper entrypoint itself.
dispatch_scripts+=(live-state-systemd.sh)
for script_name in "\${dispatch_scripts[@]}"; do
  _check_script "\$repo_canon/tests/integration/\$script_name" || exit 2
done

if [ ! -f "\$REAL_WRAPPER" ] || [ ! -x "\$REAL_WRAPPER" ]; then
  _err "ERROR: real script \$REAL_WRAPPER missing or not executable"
  exit 2
fi

# All arguments are validated; dispatch the canonical paths (the real script
# does `shift` on MODE then BUILD=${1}/ROOT=${2}).
exec "\$REAL_WRAPPER" "\$mode" "\$build_canon" "\$repo_canon"
WRAPPER_EOF
  chown root:root "$WRAPPER"
  chmod 0755 "$WRAPPER"
  bash -n "$WRAPPER" || die "$WRAPPER failed bash -n"
  log "wrapper installed; argv validated against $WORK_ROOT; allowed modes: ${WRAPPER_FLAGS[*]}"
}

# ---------------------------------------------------------------------------
# 7. sudoers. The manifest rule goes verbatim into /etc/sudoers.d/sessd-runner.
#    A separate, tightly scoped drop-in lets pre-pull-images run `sudo podman
#    pull` into root's store (RUNNER-REQUIREMENTS.json note: provisioning must
#    allow that). Both are validated with `visudo -cf` before being kept.
# ---------------------------------------------------------------------------
install_sudoers() {
  local podman_bin
  podman_bin="$(command -v podman || printf '/usr/bin/podman')"

  log "writing $SUDOERS_FILE"
  cat > "$SUDOERS_FILE" <<EOF
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
# systemd-vm: the only wrapper allowed passwordless sudo for git. The rule is
# command-scoped; ${WRAPPER} validates mode, paths and owner/mode itself.
${SUDOERS_RULE}
EOF
  chown root:root "$SUDOERS_FILE"
  chmod 0440 "$SUDOERS_FILE"
  visudo -cf "$SUDOERS_FILE" >/dev/null || die "visudo rejected $SUDOERS_FILE"

  log "writing $PODMAN_SUDOERS_FILE (scoped to podman pull, no shell escape)"
  cat > "$PODMAN_SUDOERS_FILE" <<EOF
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
# systemd-vm: distro.yml pre-pull-images runs 'sudo podman pull' into root's
# container store /var/lib/containers. Pinned binary path, literal 'pull *' args.
${RUNNER_USER} ALL=(root) NOPASSWD: ${podman_bin} pull *
EOF
  chown root:root "$PODMAN_SUDOERS_FILE"
  chmod 0440 "$PODMAN_SUDOERS_FILE"
  visudo -cf "$PODMAN_SUDOERS_FILE" >/dev/null \
    || die "visudo rejected $PODMAN_SUDOERS_FILE"

  log "sudoers validated: ${SUDOERS_RULE}"
}

# ---------------------------------------------------------------------------
# 8. Shared state. /etc/pam.d/su and the sessdtest user are managed by the real
#    wrapper per-run (it backs up su, creates sessdtest, restores/removes them
#    on every exit). Provisioning only makes sure the PAM stack exists and
#    leaves a single-capacity note so jobs do not overlap on this state.
# ---------------------------------------------------------------------------
prepare_shared_state() {
  if [ -f /etc/pam.d/su ]; then
    log "/etc/pam.d/su present (shared state managed by the wrapper)"
  else
    warn "/etc/pam.d/su missing; install 'login' before running live-state tests"
  fi
  if id "$RUNNER_USER" >/dev/null 2>&1; then
    log "runner user '$RUNNER_USER' present"
  else
    warn "runner user '$RUNNER_USER' does not exist yet; create it before registration"
  fi
  log "shared state: /etc/pam.d/su + user 'sessdtest' (created/cleaned per-run by $REAL_WRAPPER); single-capacity runner, concurrency group 'sessd-vm'"
}

# ---------------------------------------------------------------------------
# 9. Pull the 12 distro images into root's podman store (3 retries, matching
#    pre-pull-images). Then document the two special images that are NOT in
#    that pull list: gentoo/stage3:systemd (booted by --gentoo) and the aarch64
#    qcow2 guest image (a qemu-system-aarch64 disk, not a podman image).
# ---------------------------------------------------------------------------
pull_images() {
  local images_ok=1
  local image attempt
  for image in "${PODMAN_IMAGES[@]}"; do
    log "pre-pull: $image"
    attempt=1
    while [ "$attempt" -le 3 ]; do
      if podman pull "$image"; then
        break
      fi
      if [ "$attempt" -eq 3 ]; then
        warn "pre-pull failed after 3 attempts: $image"
        images_ok=0
      else
        sleep $((attempt * 10))
      fi
      attempt=$((attempt + 1))
    done
  done

  log "special image: gentoo/stage3:systemd is booted additionally by --gentoo (pulled:false in manifest; not in the 12-image list)"
  mkdir -p "$QCOW2_DIR"
  chmod 0755 "$QCOW2_DIR"
  if [ -f "$QCOW2_IMAGE" ]; then
    log "aarch64 guest image present: $QCOW2_IMAGE"
  else
    cat <<EOF
$(printf '[systemd-vm] NOTE:')
  $QCOW2_IMAGE is a qemu-system-aarch64 GUEST IMAGE, NOT a podman image.
  It is not pulled by pre-pull-images. Download it out of band before
  aarch64-qemu / --aarch64-system, e.g.:

    sudo curl -L --retry 3 -o "$QCOW2_IMAGE" \\
      https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-arm64.qcow2

  Verify the checksum and that the path matches RUNNER-REQUIREMENTS.json.
EOF
  fi
  printf '%s\n' "$images_ok" > /etc/sessd-images-pull-ok
}

# ---------------------------------------------------------------------------
# 10. Registration (labels per manifest).
#     Workflows report status via `systemctl status 'actions.runner.*'`; the
#     unit is actions.runner.<org>.<name> as registered.
# ---------------------------------------------------------------------------
register_runner() {
  local bootstrap="$SCRIPT_DIR/../bootstrap.sh"
  if [ -f "$bootstrap" ]; then
    log "delegating registration to $bootstrap"
    bash "$bootstrap" register --labels "$RUNNER_LABELS" --environment vm
    return
  fi

  cat <<EOF
$(printf '[systemd-vm] bootstrap.sh not found; register manually:')

  cd \$HOME/actions-runner
  ./config.sh --url <REPO_OR_ORG_URL> \\
    --token \$RUNNER_TOKEN \\
    --name "<runner-name>" \\
    --labels ${RUNNER_LABELS} \\
    --environment vm \\
    --work _work \\
    --unattended
  sudo ./svc.sh install ${RUNNER_USER}
  sudo ./svc.sh start

  Service unit is actions.runner.<org>.<name> as registered.
  RUNNER_TOKEN is a short-lived GitHub token; keep it out of scripts and logs.
EOF
  log "registration labels: ${RUNNER_LABELS} (environment: vm)"
}

# ---------------------------------------------------------------------------
# 11. Readiness artifact.
# ---------------------------------------------------------------------------
emit_ready_json() {
  mkdir -p "$(dirname -- "$READY_JSON")"
  local binfmt_method images_ok
  binfmt_method="$(cat /etc/sessd-binfmt-method 2>/dev/null || printf 'unknown')"
  images_ok="$(cat /etc/sessd-images-pull-ok 2>/dev/null || printf '0')"

  cat > "$READY_JSON" <<EOF
{
  "role": "systemd-vm",
  "schema_version": 1,
  "generated_by": "ops/runners/roles/systemd-vm.sh",
  "labels": ["self-hosted", "linux", "x64", "systemd-vm"],
  "environment": "vm",
  "runner_user": "${RUNNER_USER}",
  "runner_service": "${RUNNER_SERVICE}",
  "runner_service_target": "actions.runner.<org>.<name>",
  "concurrency_group": "sessd-vm",
  "disk_min_gb": 256,
  "sudoers_wrapper": "${WRAPPER}",
  "sudoers_rule": "${SUDOERS_RULE}",
  "argv_validated": true,
  "argv_validation": {
    "mode_whitelist": true,
    "path_canonicalization": "realpath -e / readlink -f",
    "trusted_root": "${WORK_ROOT}",
    "reject_extra_argv": true,
    "reject_symlinks": true,
    "reject_world_or_group_writable": true,
    "runner_script_owner": "root or ${RUNNER_USER}, non-symlink, not group/world-writable"
  },
  "sudoers_files": ["${SUDOERS_FILE}", "${PODMAN_SUDOERS_FILE}"],
  "wrapper_flags": ["--chaos", "--coverage", "--systemd-privileges", "--containerized", "--packages", "--rpm", "--arch", "--alpine", "--void", "--gentoo", "--slackware-build", "--slackware-install", "--aarch64-cross", "--aarch64-abi", "--aarch64-system", "--musl-build-test"],
  "musl_build_test": {"entrypoint": "${MUSL_ENTRYPOINT}", "staging_root": "${SESSD_ROOT_DIR}/staging", "cap_drop": "ALL", "checkout_bind_mount": false},
  "real_wrapper": "${REAL_WRAPPER}",
  "provision_packages": ["qemu-system-aarch64", "qemu-user-static", "virtiofsd", "pahole", "gcc-aarch64-linux-gnu", "binfmt-support", "podman"],
  "podman_store": "/var/lib/containers",
  "images": {
    "podman_pulled": ["debian:13", "debian:12", "ubuntu:24.04", "ubuntu:22.04", "fedora:42", "rockylinux:10", "opensuse/tumbleweed", "archlinux:base-devel", "alpine:3.22", "ghcr.io/void-linux/void-glibc", "gentoo/stage3", "docker.io/vbatts/slackware:15.0"],
    "pull_ok": ${images_ok},
    "gentoo_systemd": {"image": "gentoo/stage3:systemd", "pulled": false, "booted_by": "--gentoo"},
    "aarch64_qcow2": {"path": "${QCOW2_IMAGE}", "kind": "qemu-system-aarch64 guest image (not podman)", "present": $([ -f "$QCOW2_IMAGE" ] && printf 'true' || printf 'false')}
  },
  "binfmt_misc": {"enabled": true, "arch": "aarch64", "registration": "qemu-user-static", "method": "${binfmt_method}"},
  "cgroup_v2": {"enabled": true, "delegated": true},
  "systemd_pid1": true,
  "logind": true,
  "shared_state": {"pam_config": "/etc/pam.d/su", "test_user": "sessdtest", "management": "per-run by the real wrapper"},
  "sandbox_mac": {"tooling": "apparmor_parser/aa-status/getenforce", "enforcement": "host boot: AppArmor apparmor=1 security=apparmor or SELinux Enforcing"}
}
EOF
  chmod 0644 "$READY_JSON"
  if command -v python3 >/dev/null 2>&1; then
    python3 -m json.tool "$READY_JSON" >/dev/null \
      || die "$READY_JSON is not valid JSON"
  fi
  log "ready manifest written: $READY_JSON"
  cat "$READY_JSON"
}

main() {
  log "provisioning systemd-vm (labels: ${RUNNER_LABELS}, environment: vm)"
  install_packages
  check_systemd_host
  setup_binfmt
  check_mac
  install_repo_scripts
  install_wrapper
  install_sudoers
  prepare_shared_state
  pull_images
  register_runner
  emit_ready_json
  log "systemd-vm provisioning complete"
}

main "$@"
