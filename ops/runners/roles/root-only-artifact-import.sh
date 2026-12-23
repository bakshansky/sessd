#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Root-owned, argv-pinned importer for the 4th runner role (root-only).
#
# Accepts ONLY a verified dist artifact plus root-owned recipes from a pinned
# RECIPE_REF. Never takes paths from argv, env, or `_work`: the caller passes
# coordinates only (tag, sha256, recipe_ref, mode). No `sh -c`, no `eval`, no
# `git` checkout, no sudoers rule for the runner user.
#
# Usage (root only, exact argv):
#   /usr/local/bin/sessd-artifact-import.sh \
#       --tag <vX.Y.Z> --sha256 <64-hex> --recipe-ref <hex-sha> --mode <MODE>
#
# Provisioned by infra:
#   /etc/sessd/keyring/release.gpg         0644 root:root (gpgv public keyring)
#   /etc/sessd/keyring/keyring.json        0644 root:root (FPR, tag_regex,
#                                          pinned_recipe_ref, pinned_artifacts)
#   /opt/sessd/recipes/<RECIPE_REF>/       0755 root:root (root-owned recipes)
#   /etc/sessd/recipes-manifest.json       0644 root:root (SHA-256 per recipe)
#   /usr/local/bin/verify-dist-artifact.py / tools/dev/verify-dist-artifact.py
#   /var/lib/sessd/{inbox,extracted,results} 0700 root:root
#
# Missing or mismatched inputs always fail closed with a JSON verdict.
#
# The embedded Python heredocs use 4-space Python indentation inside <<'PY'
# blocks only; all shell code uses tabs.

set -euo pipefail

umask 077
export LC_ALL=C
unset BASH_ENV CDPATH ENV GLOBIGNORE IFS PYTHONPATH PYTHONSTARTUP TMPDIR SESSD_* || true

readonly KEYRING_DIR="/etc/sessd/keyring"
readonly KEYRING="${KEYRING_DIR}/release.gpg"
readonly KEYRING_JSON="${KEYRING_DIR}/keyring.json"
readonly RECIPES_MANIFEST="/etc/sessd/recipes-manifest.json"
readonly RECIPES_ROOT="/opt/sessd/recipes"
readonly LIB_ROOT="/var/lib/sessd"
readonly INBOX_ROOT="${LIB_ROOT}/inbox"
readonly EXTRACTED_ROOT="${LIB_ROOT}/extracted"
readonly RESULTS_ROOT="${LIB_ROOT}/results"
readonly VERIFIER="${VERIFIER:-/usr/local/bin/verify-dist-artifact.py}"
readonly GH_RELEASE_BASE="${GH_RELEASE_BASE:-https://github.com/sobachki/sessd/releases/download}"

readonly MODES=(
	--chaos --coverage --systemd-privileges --containerized --packages
	--rpm --arch --alpine --void --gentoo --slackware-build
	--slackware-install --aarch64-cross --aarch64-abi --aarch64-system
	--musl-build-test
)

TAG=""
SHA256=""
RECIPE_REF=""
MODE=""

usage() {
	printf 'usage: %s --tag <vX.Y.Z> --sha256 <64-hex> --recipe-ref <hex-sha> --mode <MODE>\n' "$0"
}

die() {
	printf '{"tool":"root-only-artifact-import","ok":false,"error":"%s"}\n' "$1" >&2
	exit 2
}

while [ "$#" -gt 0 ]; do
	case "$1" in
		--tag)
			[ "$#" -ge 2 ] || die "missing value for --tag"
			[ -z "$TAG" ] || die "duplicate --tag"
			TAG="$2"
			shift 2
			;;
		--sha256)
			[ "$#" -ge 2 ] || die "missing value for --sha256"
			[ -z "$SHA256" ] || die "duplicate --sha256"
			SHA256="$2"
			shift 2
			;;
		--recipe-ref)
			[ "$#" -ge 2 ] || die "missing value for --recipe-ref"
			[ -z "$RECIPE_REF" ] || die "duplicate --recipe-ref"
			RECIPE_REF="$2"
			shift 2
			;;
		--mode)
			[ "$#" -ge 2 ] || die "missing value for --mode"
			[ -z "$MODE" ] || die "duplicate --mode"
			MODE="$2"
			shift 2
			;;
		-h | --help)
			usage
			exit 0
			;;
		*)
			die "unexpected argument: $1"
			;;
	esac
done

[ "$(id -u)" -eq 0 ] || die "must run as uid 0"
[ "$(id -g)" -eq 0 ] || die "must run as gid 0"
[ -n "$TAG" ] && [ -n "$SHA256" ] && [ -n "$RECIPE_REF" ] && [ -n "$MODE" ] \
	|| { usage >&2; die "all four options are required"; }

case "$TAG" in
	v[0-9]*.[0-9]*.[0-9]*) ;;
	*) die "tag must match vX.Y.Z" ;;
esac
case "$SHA256" in
	*[!0-9a-f]*) die "sha256 must be lowercase hex" ;;
esac
[ "${#SHA256}" -eq 64 ] || die "sha256 must be 64 hex characters"
case "$RECIPE_REF" in
	*[!0-9a-fA-F]*) die "recipe-ref must be hex" ;;
esac
[ "${#RECIPE_REF}" -ge 7 ] && [ "${#RECIPE_REF}" -le 64 ] \
	|| die "recipe-ref must be a hex commit SHA"
mode_ok=false
for allowed in "${MODES[@]}"; do
	if [ "$MODE" = "$allowed" ]; then
		mode_ok=true
		break
	fi
done
[ "$mode_ok" = true ] || die "mode is not in the pinned whitelist"

VERSION="${TAG#v}"
TARBALL_NAME="sessd-${VERSION}.tar.gz"
SUM_NAME="${TARBALL_NAME}.sha256sum"
SIG_NAME="${TARBALL_NAME}.sig"

for path in "$KEYRING" "$KEYRING_JSON" "$RECIPES_MANIFEST" "$VERIFIER"; do
	[ -f "$path" ] || die "missing root-owned prerequisite: $path"
done
[ -d "$RECIPES_ROOT" ] || die "missing root-owned recipes root: $RECIPES_ROOT"

RELEASE_URL="${GH_RELEASE_BASE}/${TAG}"
INBOX="${INBOX_ROOT}/${SHA256}"
EXTRACTED="${EXTRACTED_ROOT}/${SHA256}"
RECIPE_DIR="${RECIPES_ROOT}/${RECIPE_REF}"
RESULT_DIR="${RESULTS_ROOT}/${SHA256}/${MODE#--}"

# Refuse to reuse an existing inbox or extraction directory (no TOCTOU).
[ ! -e "$INBOX" ] || die "inbox already exists for digest"
[ ! -e "$EXTRACTED" ] || die "extraction already exists for digest"
[ -f "${RECIPE_DIR}/recipes-manifest.json" ] || die "pinned recipe tree is missing"

install -d -m 0700 -o root -g root "$INBOX"
install -d -m 0700 -o root -g root "$EXTRACTED"
install -d -m 0700 -o root -g root "$RESULTS_ROOT"

# Download only the canonical release assets of the pinned tag. No checkout,
# no mutable branch ref, no GH_TOKEN from the caller environment.
for name in "$TARBALL_NAME" "$SUM_NAME" "$SIG_NAME"; do
	if ! curl --fail --silent --show-error --location --max-time 120 \
		--proto '=https' --proto-redir '=https' \
		-o "${INBOX}/${name}" "${RELEASE_URL}/${name}"; then
		die "cannot fetch pinned release asset: ${name}"
	fi
done
chmod 0600 "${INBOX}/${TARBALL_NAME}" "${INBOX}/${SUM_NAME}" "${INBOX}/${SIG_NAME}"
chown root:root "${INBOX}/${TARBALL_NAME}" "${INBOX}/${SUM_NAME}" "${INBOX}/${SIG_NAME}"

# Verifier enforces sha256sum -c, gpgv against the root-owned keyring,
# (tag, sha256, recipe_ref) allowlist, and tar member policy, fail-closed.
if ! python3 "$VERIFIER" \
	--tarball "${INBOX}/${TARBALL_NAME}" \
	--sumfile "${INBOX}/${SUM_NAME}" \
	--sig "${INBOX}/${SIG_NAME}" \
	--keyring "$KEYRING" \
	--keyring-json "$KEYRING_JSON" \
	--tag "$TAG" \
	--recipe-ref "$RECIPE_REF" \
	> "${INBOX}/verification.json" 2>"${INBOX}/verification.err"; then
	printf '{"tool":"root-only-artifact-import","ok":false,"error":"verification failed","detail":"%s"}\n' \
		"$(tr -d '\r\n' < "${INBOX}/verification.err" | head -c 400)" >&2
	exit 2
fi
chmod 0600 "${INBOX}/verification.json"

# Unpack with no owner/permission inheritance from the archive, then verify
# the extracted tree with the same fd-based policy.
if ! tar -xzf "${INBOX}/${TARBALL_NAME}" -C "$EXTRACTED" \
	--no-same-owner --no-same-permissions --numeric-owner; then
	die "tar extraction failed"
fi
if ! python3 - "$EXTRACTED" <<'PY'
import os, stat, sys
root = sys.argv[1]
deny = frozenset({".git", ".gitmodules", ".gitignore", ".gitattributes", ".ssh", ".gnupg"})
fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
try:
    st = os.fstat(fd)
    if st.st_uid != 0 or st.st_gid != 0 or (st.st_mode & 0o077):
        sys.exit("extracted root violates ownership/mode")
    stack = [(fd, "")]
    while stack:
        parent, prefix = stack.pop()
        for name in os.listdir(parent):
            if name in deny or name.startswith(".git"):
                sys.exit("forbidden entry: %s%s" % (prefix, name))
            cfd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            try:
                st = os.fstat(cfd)
                if st.st_uid != 0 or st.st_gid != 0 or (st.st_mode & 0o022) \
                        or (st.st_mode & 0o7000):
                    sys.exit("ownership/mode violation: %s%s" % (prefix, name))
                if stat.S_ISDIR(st.st_mode):
                    # Keep the directory FD open on the stack; close it in
                    # the outer finally once traversal finishes.
                    stack.append((cfd, prefix + name + "/"))
                    continue
                if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                    sys.exit("link/special violation: %s%s" % (prefix, name))
            finally:
                if not stat.S_ISDIR(st.st_mode):
                    os.close(cfd)
finally:
    while stack:
        os.close(stack.pop()[0])
    os.close(fd)
PY
then
	die "extracted tree validation failed"
fi

# Verify root-owned recipes against the root-owned manifest before use.
if ! python3 - "$RECIPE_DIR" "$RECIPES_MANIFEST" "$MODE" <<'PY'
import hashlib, json, os, stat, sys
root, manifest_path, mode = sys.argv[1:4]
try:
    manifest = json.load(open(manifest_path, encoding="ascii"))
except (OSError, ValueError) as exc:
    sys.exit("cannot read recipes manifest: %s" % exc)
if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), dict):
    sys.exit("recipes manifest has no files map")
if manifest.get("recipe_ref") and manifest["recipe_ref"] != os.path.basename(root):
    sys.exit("recipes manifest recipe_ref mismatch")
expected = manifest["files"]
seen = set()
fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
try:
    stack = [(fd, "")]
    while stack:
        parent, prefix = stack.pop()
        for name in os.listdir(parent):
            if name == ".git" or name.startswith(".git"):
                sys.exit("forbidden git metadata in recipes")
            rel = prefix + name
            cfd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            try:
                st = os.fstat(cfd)
                if st.st_uid != 0 or st.st_gid != 0 or (st.st_mode & 0o022) \
                        or (st.st_mode & 0o7000):
                    sys.exit("ownership/mode violation: %s" % rel)
                if stat.S_ISDIR(st.st_mode):
                    stack.append((cfd, rel + "/"))
                    continue
                if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                    sys.exit("link/special violation: %s" % rel)
                h = hashlib.sha256()
                while True:
                    chunk = os.read(cfd, 1024 * 1024)
                    if not chunk:
                        break
                    h.update(chunk)
                seen.add(rel)
                if expected.get(rel) != h.hexdigest():
                    sys.exit("recipe hash mismatch: %s" % rel)
            finally:
                if not stat.S_ISDIR(st.st_mode):
                    os.close(cfd)
finally:
    while stack:
        os.close(stack.pop()[0])
    os.close(fd)
if seen != set(expected.keys()):
    sys.exit("recipe file set mismatch")
recipe = "modes/%s.sh" % mode.lstrip("-")
if recipe not in seen:
    sys.exit("pinned recipe missing for mode: %s" % mode)
PY
then
	die "recipe tree validation failed"
fi

install -d -m 0700 -o root -g root "$RESULT_DIR"
printf '{"tool":"root-only-artifact-import","ok":true,"tag":"%s","sha256":"%s","recipe_ref":"%s","mode":"%s","extracted":"%s","recipe_dir":"%s","result_dir":"%s"}\n' \
	"$TAG" "$SHA256" "$RECIPE_REF" "$MODE" "$EXTRACTED" "$RECIPE_DIR" "$RESULT_DIR"
exit 0
