#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Shared GitHub Actions self-hosted runner bootstrap for the sessd roles.
#
#   bash ops/runners/runner-service.sh register <ROLE> <LABELS>
#   bash ops/runners/runner-service.sh install  [ROLE]
#   bash ops/runners/runner-service.sh status
#
# NOTHING here is role-specific code: the role only supplies its LABELS (from
# .github/workflows/RUNNER-REQUIREMENTS.json) and selects the service user.
#
# Required environment for `register`:
#   GH_REPO       owner/repo, e.g. <owner>/<repo>
#   RUNNER_TOKEN  short-lived registration token (see die_missing_env below)
# Optional environment:
#   RUNNER_VERSION  pinned runner version; when unset the latest release is
#                   queried from the GitHub API (falls back to the pin below).
#   RUNNER_DIR      install directory (default /opt/actions-runner).
#   RUNNER_USER     service user for non-root roles (default git).
#   SESSD_TRUSTED_ONLY_UNPRIV  set to 1 to run the trusted-only service as
#                   RUNNER_USER instead of root (opt-in; default is root to
#                   avoid breaking the currently provisioned host). Root-owned
#                   recipes are then dispatched via the separate argv-pinned
#                   entrypoint ops/runners/roles/trusted-only-root.sh.
#
# Run as root. Do not put tokens in this file, in labels, or in logs.

set -euo pipefail

readonly RUNNER_DIR="${RUNNER_DIR:-/opt/actions-runner}"
readonly RUNNER_USER="${RUNNER_USER:-git}"
# Opt-in unprivileged trusted-only service (default 0 keeps the current host
# working until infra rolls out the root-owned entrypoint and sudoers rule).
readonly SESSD_TRUSTED_ONLY_UNPRIV="${SESSD_TRUSTED_ONLY_UNPRIV:-0}"
# Fallback pin used only when the GitHub API cannot be reached. Override with
# RUNNER_VERSION to reproduce a known-good runner build.
readonly DEFAULT_RUNNER_VERSION="2.339.1"

log()  { printf '[runner-service] %s\n' "$*"; }
warn() { printf '[runner-service] WARNING: %s\n' "$*" >&2; }
die()  { printf '[runner-service] ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<EOF
usage: $0 <command> [args]

commands:
  register ROLE LABELS   download (if needed) and configure the runner.
                         ROLE   e.g. sessd-heavy, trusted-only, systemd-vm
                         LABELS comma-separated, e.g. self-hosted,linux,x64,sessd-heavy
  install  [ROLE]        install+start the svc.sh service (user: git; root for
                         trusted-only unless SESSD_TRUSTED_ONLY_UNPRIV=1).
                         ROLE is only needed for trusted-only.
  status                 show svc.sh status and every actions.runner.* unit.

environment for register:
  GH_REPO        owner/repo (required)
  RUNNER_TOKEN   registration token (required)
  RUNNER_VERSION optional version pin
  RUNNER_DIR     optional install dir (default /opt/actions-runner)
  RUNNER_USER    optional service user (default git)
  SESSD_TRUSTED_ONLY_UNPRIV  1 to run trusted-only as RUNNER_USER
EOF
}

# Command dispatch: help is always available; provisioning commands need root.
case "${1:-}" in
	-h|--help|help) usage; exit 0 ;;
	"")             usage >&2; exit 2 ;;
esac

# Provisioning/status commands touch a system service or its config: require root.
if [ "$(id -u)" -ne 0 ]; then
	die "must run as root (try: sudo $0 $*)"
fi

# trusted-only currently runs its runner process as root so the four rootful
# jobs inherit uid 0 (host PID/network, CAP_NET_ADMIN, PAM). With
# SESSD_TRUSTED_ONLY_UNPRIV=1 the runner process runs as RUNNER_USER instead,
# and root-owned recipes are invoked only through the separate argv-pinned
# entrypoint ops/runners/roles/trusted-only-root.sh (deployed as 0755
# root:root with a single sudoers rule). All other roles run as RUNNER_USER.
runner_user_for_role() {
	case "${1:-}" in
		trusted-only)
			case "$SESSD_TRUSTED_ONLY_UNPRIV" in
				1) printf '%s' "$RUNNER_USER" ;;
				*) printf 'root' ;;
			esac
			;;
		*) printf '%s' "$RUNNER_USER" ;;
	esac
}

die_missing_env() {
	local name="$1"
	die "${name} is not set.

	Export it before running register, e.g.:
		export GH_REPO='<owner>/<repo>'
		export RUNNER_TOKEN='<token>'

	Get a registration token in the GitHub web UI:
		Settings -> Actions -> Runners -> New self-hosted runner
		(copy the token printed by ./config.sh), or from the CLI:
		gh api -X POST repos/\${GH_REPO}/actions/runners/registration-token --jq .token

	The token is short-lived and single-use. Never commit it or pass it via argv."
}

# Resolve the runner tarball version. Env pin wins; otherwise ask the API and
# fall back to the compile-time pin when offline.
resolve_version() {
	if [ -n "${RUNNER_VERSION:-}" ]; then
		printf '%s' "$RUNNER_VERSION"
		return
	fi
	local latest=""
	if command -v curl >/dev/null 2>&1; then
		latest="$(
			curl -fsSL --max-time 10 https://api.github.com/repos/actions/runner/releases/latest 2>/dev/null \
				| sed -nE 's/.*"tag_name"[[:space:]]*:[[:space:]]*"v?([0-9]+\.[0-9]+\.[0-9]+)".*/\1/p' \
				| head -n 1 || true
		)"
	fi
	if [ -n "$latest" ]; then
		printf '%s' "$latest"
	else
		warn "could not resolve latest runner version; using fallback ${DEFAULT_RUNNER_VERSION} (set RUNNER_VERSION to override)"
		printf '%s' "$DEFAULT_RUNNER_VERSION"
	fi
}

# ---------------------------------------------------------------------------
# register ROLE LABELS
# ---------------------------------------------------------------------------
register() {
	local role="${1:-}"
	local labels="${2:-}"

	[ -n "$role" ]   || die "register requires ROLE (usage: $0 register ROLE LABELS)"
	[ -n "$labels" ] || die "register requires LABELS (usage: $0 register ROLE LABELS)"

	[ -n "${GH_REPO:-}" ]      || die_missing_env GH_REPO
	[ -n "${RUNNER_TOKEN:-}" ] || die_missing_env RUNNER_TOKEN

	case "$GH_REPO" in
		*/*) : ;;
		*) die "GH_REPO must have the form owner/repo (got: '$GH_REPO')" ;;
	esac
	# Reject anything with more than one slash so the --url cannot be malformed.
	case "${GH_REPO#*/}" in
		*/*) die "GH_REPO must have the form owner/repo (got: '$GH_REPO')" ;;
	esac

	command -v curl >/dev/null 2>&1 || die "curl is required to download the runner"
	command -v tar  >/dev/null 2>&1 || die "tar is required to unpack the runner"

	local owner="${GH_REPO%%/*}"
	local repo="${GH_REPO#*/}"
	local url="https://github.com/${owner}/${repo}"
	local user
	user="$(runner_user_for_role "$role")"

	# Download only when the runner is not already unpacked. Upgrades are an
	# explicit operator action (delete RUNNER_DIR or set a fresh one).
	if [ ! -x "$RUNNER_DIR/config.sh" ]; then
		local version tarball archive tmp
		version="$(resolve_version)"
		tarball="actions-runner-linux-x64-${version}.tar.gz"
		archive="https://github.com/actions/runner/releases/download/v${version}/${tarball}"
		log "downloading GitHub Actions runner ${version} from ${archive}"
		mkdir -p "$RUNNER_DIR"
		if ! (
			set -e
			tmp="$(mktemp)"
			trap 'rm -f -- "$tmp"' EXIT
			curl -fL --retry 3 --retry-delay 2 -o "$tmp" "$archive" \
				|| die "download failed: ${archive} (check RUNNER_VERSION and network egress)"
			tar -xzf "$tmp" -C "$RUNNER_DIR" \
				|| die "failed to unpack ${tarball} into ${RUNNER_DIR}"
		); then
			die "runner installation failed (see errors above)"
		fi
	else
		log "runner already present in ${RUNNER_DIR}; skipping download"
	fi

	# config.sh writes .runner and .credentials in its cwd. The process that
	# later runs run.sh must own them, so hand the tree to the instance user.
	if id "$user" >/dev/null 2>&1; then
		chown -R "$user":"$user" "$RUNNER_DIR"
	else
		warn "service user '${user}' does not exist; create it before install (useradd -m -s /bin/bash ${user})"
	fi

	log "registering runner 'sessd-${role}-$(hostname -s)' for ${url}"
	(
		cd "$RUNNER_DIR"
		# --token is intentionally never echoed: config.sh does not print it and
		# this script has `set -x` disabled.
		./config.sh \
			--url "$url" \
			--token "$RUNNER_TOKEN" \
			--labels "$labels" \
			--unattended \
			--replace \
			--name "sessd-${role}-$(hostname -s)"
	)
	log "registration complete (labels: ${labels})"
}

# ---------------------------------------------------------------------------
# install_service [ROLE]
# ---------------------------------------------------------------------------
install_service() {
	local role="${1:-}"
	local user
	user="$(runner_user_for_role "$role")"

	[ -x "$RUNNER_DIR/svc.sh" ] || die "svc.sh not found in ${RUNNER_DIR}; run register first"

	log "installing svc.sh service as user '${user}'"
	(
		cd "$RUNNER_DIR"
		sudo ./svc.sh install "$user" && sudo ./svc.sh start
	)
	log "service installed and started (unit: actions.runner.<org>.<name>.service)"
}

# ---------------------------------------------------------------------------
# status
# ---------------------------------------------------------------------------
status() {
	if [ -x "$RUNNER_DIR/svc.sh" ]; then
		log "svc.sh status:"
		( cd "$RUNNER_DIR" && ./svc.sh status ) || true
	else
		warn "svc.sh not found in ${RUNNER_DIR}; showing systemd units only"
	fi

	log "actions.runner.* systemd units:"
	# Literal pool check (systemd expands the pattern where supported).
	systemctl is-active 'actions.runner.*' 2>/dev/null || true
	# Per-unit state is more reliable than the glob above, so enumerate as well.
	local units
	units="$(systemctl list-units --type=service --all --no-legend --plain \
		'actions.runner.*' 2>/dev/null | awk '{print $1}')"
	if [ -n "$units" ]; then
		while IFS= read -r unit; do
			printf '  %-60s ' "$unit"
			systemctl is-active "$unit" 2>/dev/null || true
		done <<< "$units"
	else
		log "no actions.runner.* units found"
	fi
}

case "${1:-}" in
	register)      register "${2:-}" "${3:-}" ;;
	install)       install_service "${2:-}" ;;
	status)        status ;;
	*)             printf '[runner-service] ERROR: unknown command: %s\n' "$1" >&2; usage >&2; exit 2 ;;
esac
