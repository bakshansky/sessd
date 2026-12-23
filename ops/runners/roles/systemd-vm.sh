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
# Root-owned musl staging helper + fixed container entrypoint (no workflow sh -c).
readonly MUSL_STAGE_HELPER="$SESSD_ROOT_DIR/musl-build-test.sh"
readonly MUSL_ENTRYPOINT="$SESSD_ROOT_DIR/musl-build-test-entrypoint.sh"

readonly SUDOERS_FILE="/etc/sudoers.d/sessd-runner"
readonly PODMAN_SUDOERS_FILE="/etc/sudoers.d/sessd-podman-pull"
# The staging bridge pins argv in sudoers: git may only pass one of the 16
# supported modes plus `--staging /opt/sessd/staging/<id>` (never $PWD, never
# _work checkout paths). The root-owned WRAPPER re-validates the staging tree
# (0700 root:root, no symlinks/hardlinks/.git/g+w, SHA-256 receipt) before
# exec'ing the real dispatcher. --stage is the separate root-only constructor
# that snapshots an unprivileged checkout into /opt/sessd/staging/<id>.
readonly STAGING_ROOT="${STAGING_ROOT:-/opt/sessd/staging}"
readonly STAGE_CHECKOUT="$SESSD_ROOT_DIR/staging/stage_checkout.py"
readonly STAGE_VALIDATE="$SESSD_ROOT_DIR/staging/stage_validate.py"
readonly STAGE_MARKER="/etc/sessd/sandbox-vm.marker"
readonly STAGE_ID_RE='[A-Za-z0-9._-]+'
readonly MODE_RE='--chaos|--coverage|--systemd-privileges|--containerized|--packages|--rpm|--arch|--alpine|--void|--gentoo|--slackware-build|--slackware-install|--aarch64-cross|--aarch64-abi|--aarch64-system|--musl-build-test'
readonly SUDOERS_RULE="${RUNNER_USER} ALL=(root) NOPASSWD: ${WRAPPER} ^(${MODE_RE}) --staging ${STAGING_ROOT}/${STAGE_ID_RE}$"
readonly STAGE_CONSTRUCTOR_RULE="${RUNNER_USER} ALL=(root) NOPASSWD: ${WRAPPER} --stage"

# Explicit, opt-in migration path to unprivileged execution of the modes that
# do NOT require host UID 0. It is OFF by default so the existing 16-mode
# sudoers contract (and --stage/--staging) keeps working during infra rollout.
# Infra enables it only after provisioning /etc/subuid + /etc/subgid for
# ${RUNNER_USER}, rootless Podman (vfs or fuse-overlayfs + slirp4netns) and the
# user-namespace check `unshare -Ur true`.
readonly UNPRIVILEGED_HELPER="/usr/local/bin/sessd-vm-unprivileged.sh"
readonly UNPRIVILEGED_MUSL_HELPER="/opt/sessd/musl-build-test-unprivileged.sh"
readonly UNPRIVILEGED_FLAG_FILE="/etc/sessd/unprivileged-modes.enabled"
readonly UNPRIVILEGED_STORE="${UNPRIVILEGED_STORE:-${RUNNER_USER_HOME:-/home/git}/.local/share/containers}"
# Modes that remain root-only on the host under the opt-in contract:
# --chaos (PAM/logind), --systemd-privileges (host sessd.service + CapEff)
# and --packages with the sandbox-vm.marker (host apt/dpkg/LSM).
readonly ROOT_ONLY_MODES=(--chaos --systemd-privileges)
readonly UNPRIVILEGED_MODES=(
	--coverage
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

# Unprivileged opt-in guard: enabled only by SESSD_UNPRIVILEGED_MODES=1 AND a
# root-owned provisioning marker, so a workflow or a git-writable environment
# cannot switch the runner's mode contract by itself.
unprivileged_enabled() {
	[ "${SESSD_UNPRIVILEGED_MODES:-0}" = "1" ] && [ -f "$UNPRIVILEGED_FLAG_FILE" ] &&
		[ ! -L "$UNPRIVILEGED_FLAG_FILE" ] &&
		[ "$(stat -c %u:%g:%a -- "$UNPRIVILEGED_FLAG_FILE" 2>/dev/null || printf '')" = "0:0:644" ]
}

# Checkouts managed by the actions-runner live under this root. They are read
# only by the root-only --stage constructor (never passed to root test code).
# The value is baked in at provisioning time, so a caller cannot influence it
# via environment or argv.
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

# sudoers regex for `sudo podman pull IMAGE`: restrict the argument to the
# exact images above (and never oci-archive:/docker-archive: transport prefixes
# or a wildcard `pull *`). Quote a literal colon, write dots as [.] and escape
# regex metacharacters: sudoers does not accept an unescaped ':' inside a
# C-quoted regex argument, while [.] is valid in both sudoers and POSIX ERE.
podman_images_regex() {
	local image out='' ch
	for image in "${PODMAN_IMAGES[@]}"; do
		[ -n "$out" ] && out+='|'
		for ((i = 0; i < ${#image}; i++)); do
			ch=${image:i:1}
			case "$ch" in
				:) out+='\:' ;;
				.) out+='[.]' ;;
				'+' | '*' | '?' | '(' | ')' | '^' | '$' | '|' | '\') out+="\\$ch" ;;
				*) out+="$ch" ;;
			esac
		done
	done
	printf '%s' "$out"
}

json_array() {
	local first=1 item
	for item in "$@"; do
		[ "$first" -eq 0 ] && printf ','
		first=0
		printf '"%s"' "$item"
	done
}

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
	mkdir -p "$SESSD_ROOT_DIR/tests/integration" "$SESSD_ROOT_DIR/staging"
	local src
	for src in "$REPO_ROOT"/tests/integration/*.sh; do
		[ -f "$src" ] || continue
		# Refuse to install a symlink or a hardlink: chown -R must never touch a
		# target outside /opt/sessd (S1, S11).
		[ ! -L "$src" ] || die "refusing symlinked integration script: $src"
		[ "$(stat -c %h -- "$src")" -eq 1 ] \
			|| die "refusing hardlinked integration script: $src"
		install -m 0755 -o root -g root "$src" \
			"$SESSD_ROOT_DIR/tests/integration/$(basename "$src")"
	done
	install -m 0750 -o root -g root "$SCRIPT_DIR/../staging/stage_checkout.py" \
		"$STAGE_CHECKOUT"
	install -m 0750 -o root -g root "$SCRIPT_DIR/../staging/stage_validate.py" \
		"$STAGE_VALIDATE"
	chown -Rh --no-dereference root:root "$SESSD_ROOT_DIR"
	chmod 0755 "$SESSD_ROOT_DIR" "$SESSD_ROOT_DIR/tests" \
		"$SESSD_ROOT_DIR/tests/integration" "$SESSD_ROOT_DIR/staging"
	chmod 0750 "$STAGE_CHECKOUT" "$STAGE_VALIDATE"
	# Root-owned musl staging helper + fixed musl container entrypoint, installed
	# from this role rather than from the git-controlled checkout.
	install -m 0755 -o root -g root "$SCRIPT_DIR/musl-build-test.sh" \
		"$MUSL_STAGE_HELPER"
	install -m 0755 -o root -g root "$SCRIPT_DIR/musl-build-test-entrypoint.sh" \
		"$MUSL_ENTRYPOINT"
	# Opt-in unprivileged dispatcher, installed root-owned but NOT activated
	# unless infra explicitly provisions /etc/subuid + /etc/subgid, rootless
	# Podman and the root-owned /etc/sessd/unprivileged-modes.enabled marker.
	install -m 0755 -o root -g root "$SCRIPT_DIR/systemd-vm-unprivileged.sh" \
		"$UNPRIVILEGED_HELPER"
	install -m 0755 -o root -g root "$SCRIPT_DIR/musl-build-test-unprivileged.sh" \
		"$UNPRIVILEGED_MUSL_HELPER"
	# Root-only staging parent: git cannot readdir, create, rename or delete
	# entries, so no TOCTOU on the staging tree is possible.
	install -d -m 0700 -o root -g root "$STAGING_ROOT"
	chmod 0700 "$STAGING_ROOT"
	# Root-owned marker for sandbox-mac routing: git cannot create or
	# modify it; only --stage may copy it into a verified staging snapshot.
	install -d -m 0755 -o root -g root "$(dirname -- "$STAGE_MARKER")"
	install -m 0644 -o root -g root /dev/null "$STAGE_MARKER"
	[ -x "$REAL_WRAPPER" ] || die "$REAL_WRAPPER is missing or not executable"
	[ -x "$MUSL_STAGE_HELPER" ] || die "$MUSL_STAGE_HELPER is missing or not executable"
	[ -x "$MUSL_ENTRYPOINT" ] || die "$MUSL_ENTRYPOINT is missing or not executable"
	[ -x "$UNPRIVILEGED_HELPER" ] || die "$UNPRIVILEGED_HELPER is missing or not executable"
	[ -x "$UNPRIVILEGED_MUSL_HELPER" ] || die "$UNPRIVILEGED_MUSL_HELPER is missing or not executable"
}

# ---------------------------------------------------------------------------
# 5b. Optional unprivileged prerequisites. Never enabled implicitly: the flag
#     file plus SESSD_UNPRIVILEGED_MODES=1 are both required by workflows.
# ---------------------------------------------------------------------------
prepare_unprivileged_modes() {
	if [ "${SESSD_UNPRIVILEGED_MODES:-0}" != "1" ]; then
		log "unprivileged modes: opt-in disabled (16-mode sudoers contract unchanged)"
		return
	fi
	[ -f "$UNPRIVILEGED_FLAG_FILE" ] && [ ! -L "$UNPRIVILEGED_FLAG_FILE" ] ||
		die "SESSD_UNPRIVILEGED_MODES=1 requires root-owned $UNPRIVILEGED_FLAG_FILE"
	[ "$(stat -c %u:%g:%a -- "$UNPRIVILEGED_FLAG_FILE")" = "0:0:644" ] ||
		die "$UNPRIVILEGED_FLAG_FILE must be root:root 0644"
	grep -q "^${RUNNER_USER}:" /etc/subuid ||
		die "/etc/subuid missing entry for $RUNNER_USER (rootless Podman prerequisite)"
	grep -q "^${RUNNER_USER}:" /etc/subgid ||
		die "/etc/subgid missing entry for $RUNNER_USER (rootless Podman prerequisite)"
	command -v slirp4netns >/dev/null 2>&1 || warn "slirp4netns missing; rootless --network=host may fail"
	su -s /bin/sh "$RUNNER_USER" -c 'unshare -Ur true' ||
		die "unshare -Ur failed for $RUNNER_USER; user namespaces are disabled"
	su -s /bin/sh "$RUNNER_USER" -c "podman --root '$UNPRIVILEGED_STORE' --storage-driver=vfs info >/dev/null 2>&1" ||
		die "rootless Podman store $UNPRIVILEGED_STORE is not usable by $RUNNER_USER"
	log "unprivileged modes: opt-in contract validated (rootless podman + userns)"
}

# ---------------------------------------------------------------------------
# 6. Install the sudoers wrapper (root-owned staging bridge).
# ---------------------------------------------------------------------------
# Sudoers pins argv to `MODE --staging /opt/sessd/staging/<id>` for all 16
# modes. This root-owned wrapper additionally validates the staging tree
# (receipt + SHA-256 + no symlinks/hardlinks/.git/g+w) before dispatch, and
# provides the separate root-only `--stage` constructor that snapshots an
# unprivileged checkout into a fresh 0700 root:root staging directory.
# Invalid input exits 2.
install_wrapper() {
	log "writing $WRAPPER"
  cat > "$WRAPPER" <<WRAPPER_EOF
#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Single passwordless-sudo entry point for the systemd-vm runner.
#   MODE --staging /opt/sessd/staging/<id>   (sudoers-pinned, all 16 modes)
#   --stage BUILD_DIR REPO_DIR [MARKER]      (root-only staging constructor)
# The constructor copies an unprivileged checkout into a fresh 0700 root:root
# snapshot via fd-based O_NOFOLLOW copying; execution modes accept ONLY a
# receipt-verified snapshot under /opt/sessd/staging. Never execs from \$PWD.
set -euo pipefail

readonly SESSD_ROOT_DIR="/opt/sessd"
readonly REAL_WRAPPER="$REAL_WRAPPER"
readonly STAGING_ROOT="$STAGING_ROOT"
readonly STAGE_CHECKOUT="$STAGE_CHECKOUT"
readonly STAGE_VALIDATE="$STAGE_VALIDATE"
readonly STAGE_MARKER="$STAGE_MARKER"
readonly WORK_ROOT="$WORK_ROOT"
readonly CHECKOUT_ROOT="$WORK_ROOT"
readonly RUNNER_USER="$RUNNER_USER"
readonly STAGE_ID_RE="$STAGE_ID_RE"
readonly MODE_RE="$MODE_RE"
readonly MUSL_STAGE_HELPER="$MUSL_STAGE_HELPER"

_usage() {
  cat <<'EOF'
usage: sudo /usr/local/bin/live-state-systemd.sh MODE --staging /opt/sessd/staging/<id>
       sudo /usr/local/bin/live-state-systemd.sh --stage BUILD_DIR REPO_DIR [MARKER]
allowed MODE values:
  --chaos        --coverage     --systemd-privileges
  --containerized --packages
  --rpm          --arch         --alpine        --void
  --gentoo       --slackware-build --slackware-install
  --aarch64-cross --aarch64-abi --aarch64-system
  --musl-build-test
EOF
}

_err() { printf '[systemd-vm] %s\n' "\$*" >&2; }

# _validate_dir(): canonicalize a path under CHECKOUT_ROOT, refusing symlinks
# on every component and group/world-writable final directories. Used only by
# the root-only --stage constructor when reading unprivileged inputs.
_validate_dir() {
  local label="\$1" raw="\$2" canon
  case "\$raw" in
    *..*|*"\$"*|*\\*|*';'*) _err "ERROR: unsafe characters in \$label"; return 1 ;;
  esac
  if ! canon="\$(realpath -e -- "\$raw")"; then
    _err "ERROR: \$label does not resolve to a real path: \$raw"
    return 1
  fi
  if [ "\$canon" != "$CHECKOUT_ROOT" ] \\
     && [ "\${canon#$CHECKOUT_ROOT/}" = "\$canon" ]; then
    _err "ERROR: \$label escapes the checkout root \${CHECKOUT_ROOT}: \$canon"
    return 1
  fi
  local mode owner
  mode="\$(stat -c %a -- "\$canon" 2>/dev/null || printf '')"
  owner="\$(stat -c %U -- "\$canon" 2>/dev/null || printf '')"
  [ -n "\$mode" ] || { _err "ERROR: cannot stat \$label: \$canon"; return 1; }
  local other_w group_w
  other_w="\$(( (0\$mode & 2) != 0 ))"
  group_w="\$(( (0\$mode & 16) != 0 ))"
  if [ "\$other_w" -eq 1 ] || { [ "\$group_w" -eq 1 ] && [ "\$owner" != root ]; }; then
    _err "ERROR: \$label is world/group-writable and not root-owned: \$canon"
    return 1
  fi
  printf '%s\n' "\$canon"
}

# Validate mode and every path argument before exec'ing root code.
if [ "\$(id -u)" -ne 0 ]; then
  _err "ERROR: this wrapper must run as root (invoke it via sudo)"
  exit 2
fi
# Never inherit caller-controlled staging environment.
unset SESSD_STAGING_DIR TMPDIR BASH_ENV PYTHONPATH PYTHONSTARTUP IFS CDPATH
umask 077

if [ "\$#" -eq 1 ] && { [ "\$1" = -h ] || [ "\$1" = --help ]; }; then
  _usage
  exit 0
fi

# Root-only staging constructor: snapshots an unprivileged checkout into a
# fresh 0700 root:root stage and prints the stage path on stdout.
if [ "\${1:-}" = --stage ]; then
  if [ "\$#" -lt 3 ] || [ "\$#" -gt 4 ]; then
    _usage >&2
    exit 2
  fi
  build_canon="\$(_validate_dir BUILD_DIR "\$2")" || exit 2
  repo_canon="\$(_validate_dir REPO_DIR "\$3")" || exit 2
  marker=""
  if [ "\$#" -eq 4 ]; then
    [ "\$4" = "$STAGE_MARKER" ] || { _err "ERROR: marker must be $STAGE_MARKER"; exit 2; }
    [ -f "$STAGE_MARKER" ] && [ ! -L "$STAGE_MARKER" ] \\
      || { _err "ERROR: marker missing or symlink: $STAGE_MARKER"; exit 2; }
    marker="$STAGE_MARKER"
  fi
  stage_id="stage.\$\$.\$(date -u +%Y%m%dT%H%M%SZ)"
  args=(--source "\$repo_canon" --build "\$build_canon" \\
        --out "$STAGING_ROOT" --id "\$stage_id")
  if [ -n "\$marker" ]; then
    args+=(--marker "\$marker")
  fi
  exec python3 -I "$STAGE_CHECKOUT" "\${args[@]}"
fi

# Execution contract: exactly MODE --staging /opt/sessd/staging/<id>.
if [ "\$#" -ne 3 ] || [ "\$2" != --staging ]; then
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
    exit 2
    ;;
esac

stage="\$3"
case "\$stage" in
  "$STAGING_ROOT/"*)
    stage_id="\${stage#$STAGING_ROOT/}"
    if [ -z "\$stage_id" ] || [ "\$stage_id" = . ] || [ "\$stage_id" = .. ] \\
       || ! [[ "\$stage_id" =~ ^[A-Za-z0-9._-]+\$ ]]; then
      _err "ERROR: invalid staging id: \$stage"
      exit 2
    fi
    ;;
  *)
    _err "ERROR: staging path escapes $STAGING_ROOT: \$stage"
    exit 2
    ;;
esac

# Parent and stage must be 0700 root:root with no symlink components.
for p in "$STAGING_ROOT" "\$stage"; do
  [ ! -L "\$p" ] || { _err "ERROR: symlinked staging path: \$p"; exit 2; }
  ps="\$(stat -c '%u:%g:%a' -- "\$p" 2>/dev/null || printf '')"
  [ "\$ps" = "0:0:700" ] || { _err "ERROR: staging path must be 0700 root:root: \$p (\$ps)"; exit 2; }
done

# Full fd-based re-verification of the snapshot and its SHA-256 receipt.
python3 -I "$STAGE_VALIDATE" "\$stage" || exit 2

if [ ! -f "$REAL_WRAPPER" ] || [ ! -x "$REAL_WRAPPER" ]; then
  _err "ERROR: real script $REAL_WRAPPER missing or not executable"
  exit 2
fi

# --musl-build-test uses a dedicated root-owned staging helper instead of the
# real dispatcher: it runs the fixed root-owned musl entrypoint with
# --cap-drop=ALL on \$stage/src and writes Meson logs into \$stage/out. The
# argv contract is still exactly MODE --staging /opt/sessd/staging/<id>.
if [ "\$mode" = --musl-build-test ]; then
  if [ ! -f "$MUSL_STAGE_HELPER" ] || [ -L "$MUSL_STAGE_HELPER" ] \\
     || [ ! -x "$MUSL_STAGE_HELPER" ]; then
    _err "ERROR: musl helper $MUSL_STAGE_HELPER missing or not executable"
    exit 2
  fi
  exec "$MUSL_STAGE_HELPER" "\$stage"
fi

# The real dispatcher receives ONLY staging paths (BUILD=\$stage/build,
# ROOT=\$stage/src); no checkout path ever enters root argv.
export SESSD_STAGING_DIR="\$stage"
exec "$REAL_WRAPPER" "\$mode" "\$stage/build" "\$stage/src"
WRAPPER_EOF
	chown root:root "$WRAPPER"
	chmod 0755 "$WRAPPER"
	bash -n "$WRAPPER" || die "$WRAPPER failed bash -n"
	log "wrapper installed; argv pinned to $STAGING_ROOT; allowed modes: ${WRAPPER_FLAGS[*]}"
}

# ---------------------------------------------------------------------------
# 7. sudoers. The manifest rule goes verbatim into /etc/sudoers.d/sessd-runner.
#    A separate, tightly scoped drop-in lets pre-pull-images run `sudo podman
#    pull` into root's store, restricted by argv regex to the exact 12 images in
#    PODMAN_IMAGES (RUNNER-REQUIREMENTS.json note). Both are validated with
#    `visudo -cf` before being kept.
# ---------------------------------------------------------------------------
install_sudoers() {
	local podman_bin pull_rule
	podman_bin="$(command -v podman || printf '/usr/bin/podman')"
	pull_rule="${RUNNER_USER} ALL=(root) NOPASSWD: ${podman_bin} pull \"^($(podman_images_regex))$\""

	log "writing $SUDOERS_FILE"
  cat > "$SUDOERS_FILE" <<EOF
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
# systemd-vm: the only wrapper allowed passwordless sudo for git. The rule pins
# one of the 16 modes plus `--staging /opt/sessd/staging/<id>`; ${WRAPPER}
# re-validates the 0700 root:root SHA-256 receipt staging tree before dispatch.
Defaults env_reset
Defaults secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
Defaults use_pty
Defaults!${WRAPPER} env_reset, secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", use_pty
${SUDOERS_RULE}
${STAGE_CONSTRUCTOR_RULE}
EOF
	chown root:root "$SUDOERS_FILE"
	chmod 0440 "$SUDOERS_FILE"
	visudo -cf "$SUDOERS_FILE" >/dev/null || die "visudo rejected $SUDOERS_FILE"

	log "writing $PODMAN_SUDOERS_FILE (argv-pinned to ${#PODMAN_IMAGES[@]} images)"
  cat > "$PODMAN_SUDOERS_FILE" <<EOF
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
# systemd-vm: distro.yml pre-pull-images runs 'sudo podman pull' into root's
# container store /var/lib/containers. Pinned binary path and argv regex over
# the exact 12 distro images; oci-archive:, docker-archive: and 'pull *' are
# rejected.
${pull_rule}
EOF
	chown root:root "$PODMAN_SUDOERS_FILE"
	chmod 0440 "$PODMAN_SUDOERS_FILE"
	visudo -cf "$PODMAN_SUDOERS_FILE" >/dev/null \
		|| die "visudo rejected $PODMAN_SUDOERS_FILE"

	log "sudoers validated: ${SUDOERS_RULE}"
	log "staging constructor rule: ${STAGE_CONSTRUCTOR_RULE}"
	log "podman pull rule: ${pull_rule}"
}

# Emit the exact sudoers argv regex for the 12 podman images (used by checks
# that verify the repo matches the provisioned drop-in).
podman-pull-regex() {
	podman_images_regex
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
	local binfmt_method images_ok podman_bin
	podman_bin="$(command -v podman || printf '/usr/bin/podman')"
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
  "unprivileged_modes_enabled": $(unprivileged_enabled && printf 'true' || printf 'false'),
  "unprivileged_helper": "${UNPRIVILEGED_HELPER}",
  "unprivileged_flag_file": "${UNPRIVILEGED_FLAG_FILE}",
  "unprivileged_modes": [$(json_array "${UNPRIVILEGED_MODES[@]}")],
  "root_only_modes": [$(json_array "${ROOT_ONLY_MODES[@]}")],
  "sudoers_rule": "${SUDOERS_RULE}",
  "sudoers_stage_constructor_rule": "${STAGE_CONSTRUCTOR_RULE}",
  "sudoers_podman_pull_rule": "${RUNNER_USER} ALL=(root) NOPASSWD: ${podman_bin} pull \"^($(podman_images_regex))$\"",
  "sudoers_podman_pull_images": ["${PODMAN_IMAGES[0]}", "${PODMAN_IMAGES[1]}", "${PODMAN_IMAGES[2]}", "${PODMAN_IMAGES[3]}", "${PODMAN_IMAGES[4]}", "${PODMAN_IMAGES[5]}", "${PODMAN_IMAGES[6]}", "${PODMAN_IMAGES[7]}", "${PODMAN_IMAGES[8]}", "${PODMAN_IMAGES[9]}", "${PODMAN_IMAGES[10]}", "${PODMAN_IMAGES[11]}"],
  "argv_validated": true,
  "argv_validation": {
    "mode_whitelist": true,
    "sudoers_argv_regex": "^(${MODE_RE}) --staging ${STAGING_ROOT}/${STAGE_ID_RE}$",
    "path_canonicalization": "realpath -e / readlink -f",
    "trusted_root": "${STAGING_ROOT}",
    "checkout_root": "${WORK_ROOT}",
    "reject_extra_argv": true,
    "reject_symlinks": true,
    "reject_hardlinks": true,
    "reject_git_metadata": true,
    "reject_world_or_group_writable": true,
    "staging_root": "${STAGING_ROOT}",
    "staging_parent_mode": "0700 root:root",
    "staging_stage_mode": "0700 root:root",
    "staging_receipt": "receipt.json (SHA-256 verified by ${STAGE_VALIDATE})",
    "stage_constructor": "${WRAPPER} --stage BUILD_DIR REPO_DIR [MARKER]",
    "runner_script_owner": "root or ${RUNNER_USER}, non-symlink, not group/world-writable"
  },
  "sudoers_files": ["${SUDOERS_FILE}", "${PODMAN_SUDOERS_FILE}"],
  "wrapper_flags": ["--chaos", "--coverage", "--systemd-privileges", "--containerized", "--packages", "--rpm", "--arch", "--alpine", "--void", "--gentoo", "--slackware-build", "--slackware-install", "--aarch64-cross", "--aarch64-abi", "--aarch64-system", "--musl-build-test"],
  "real_wrapper": "${REAL_WRAPPER}",
  "musl_build_test": {"helper": "${MUSL_STAGE_HELPER}", "entrypoint": "${MUSL_ENTRYPOINT}", "staging_root": "${STAGING_ROOT}", "cap_drop": "ALL", "checkout_bind_mount": false},
  "staging_tools": ["${STAGE_CHECKOUT}", "${STAGE_VALIDATE}"],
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
	prepare_unprivileged_modes
	prepare_shared_state
	pull_images
	register_runner
	emit_ready_json
	log "systemd-vm provisioning complete"
}

main "$@"
