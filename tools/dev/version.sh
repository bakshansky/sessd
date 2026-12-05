#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Single source of truth for the sessd version triplet.
#
# When sourced (`. tools/dev/version.sh`):
#   SESSD_VERSION       product version, parsed from meson.build (canonical)
#   SESSD_API_VERSION   current Varlink/PAM API version, parsed from headers
#   SESSD_SCHEMA_VERSION current DB on-disk version, parsed from headers
#   sessd_version()     print the canonical product version
#
# When executed:
#   tools/dev/version.sh get product|api|schema   print one value
#   tools/dev/version.sh check                    cross-check all
#                                                 product-version copies
#   tools/dev/version.sh                          same as `check`
#
# sessd is in beta: the API and schema versions are informational current
# values read from the code. They may change with the code.
#
# Usage from a script:
#   ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
#   . "$ROOT/tools/dev/version.sh"
#   VERSION=$SESSD_VERSION

set -eu

VERSION_ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)

# The one and only grammar for `version: '...'` in meson.build. make-dist.sh
# used this exact sed expression before version.sh existed; keep it identical.
# head -n 1 guards against a stray second match (e.g. inside a comment).
sessd_version() {
	sed -n "s/^[[:space:]]*version:[[:space:]]*'\\([^']*\\)',.*/\\1/p" \
		"$VERSION_ROOT/meson.build" | head -n 1
}

# --- canonical constants -------------------------------------------------
SESSD_VERSION=$(sessd_version)
if [ -z "$SESSD_VERSION" ]; then
	echo "version.sh: cannot read the project version from meson.build" >&2
	exit 1
fi

# Current API/schema versions are read from the code so the printed values
# always match it. They are beta information, not a contract to preserve:
# a change in the headers (or in the migration's PRAGMA user_version) is
# reported by `check` as INFO and never blocks it.
sessd_api_version() {
	api=$(sed -n 's/^#define SESSD_VARLINK_API_VERSION[[:space:]]*\([0-9]*\).*/\1/p' \
		"$VERSION_ROOT/include/sessd/varlink.h" | head -n 1)
	pam_api=$(sed -n 's/^#define SESSD_PAM_REQUIRED_API_VERSION[[:space:]]*\([0-9]*\).*/\1/p' \
		"$VERSION_ROOT/include/sessd/pam_sessd.h" | head -n 1)
	if [ -z "$api" ] || [ -z "$pam_api" ]; then
		return 1
	fi
	if [ "$api" != "$pam_api" ]; then
		return 1
	fi
	printf '%s\n' "$api"
}

sessd_schema_version() {
	# Prefer the header constant; fall back to the migration's PRAGMA value.
	schema=$(sed -n 's/^#define SESSD_DB_SCHEMA_VERSION[[:space:]]*\([0-9]*\).*/\1/p' \
		"$VERSION_ROOT/include/sessd/db.h" | head -n 1)
	if [ -z "$schema" ]; then
		schema=$(sed -n 's/.*PRAGMA user_version[[:space:]]*=[[:space:]]*\([0-9]*\).*/\1/p' \
			"$VERSION_ROOT/src/db_migrate.c" | head -n 1)
	fi
	if [ -z "$schema" ]; then
		return 1
	fi
	printf '%s\n' "$schema"
}

SESSD_API_VERSION=$(sessd_api_version || printf 'unknown')
SESSD_SCHEMA_VERSION=$(sessd_schema_version || printf 'unknown')

export SESSD_VERSION SESSD_API_VERSION SESSD_SCHEMA_VERSION

# --- check mode (read-only) -----------------------------------------------
version_check() {
	checked=0
	fail=0

	ok() { printf '  OK        %s\n' "$1"; }
	bad() { printf '  MISMATCH  %s\n' "$1"; fail=1; checked=$((checked + 1)); }
	pass() { printf '  OK        %s\n' "$1"; checked=$((checked + 1)); }

	# needle must occur literally in path (grep -F).
	check_line() {
		path=$1
		needle=$2
		checked=$((checked + 1))
		if [ ! -f "$path" ]; then
			bad "$path: missing"
			return
		fi
		if grep -qF -- "$needle" "$path"; then
			pass "$path: '$needle'"
		else
			bad "$path: expected '$needle'"
		fi
	}

	printf 'canonical package version: %s\n\n' "$SESSD_VERSION"

	# Canonical source and every "hard" duplicate of the product version.
	check_line meson.build "version: '$SESSD_VERSION'"
	check_line Doxyfile "PROJECT_NUMBER         = $SESSD_VERSION"
	check_line .convco "initialBumpVersion: $SESSD_VERSION"

	# Man page .TH headers: 3rd field "sessd <version>". Publication dates
	# in the headers are not checked.
	man_count=$(grep -lF "sessd $SESSD_VERSION" docs/man/* 2>/dev/null | wc -l | tr -d ' ')
	if [ "$man_count" -eq 9 ]; then
		pass "docs/man: $man_count files carry 'sessd $SESSD_VERSION'"
	else
		bad "docs/man: expected 9 files with 'sessd $SESSD_VERSION', found $man_count"
	fi
	check_line docs/man/pam_sessd.8 "v$SESSD_VERSION"
	check_line docs/man/pam_sessd.8 "not supported in $SESSD_VERSION"

	# Packaging metadata.
	check_line packaging/arch/PKGBUILD "pkgver=$SESSD_VERSION"
	check_line packaging/arch/PKGBUILD "_srcver=$SESSD_VERSION"
	check_line packaging/alpine/APKBUILD "pkgver=$SESSD_VERSION"
	check_line packaging/alpine/APKBUILD "sessd-$SESSD_VERSION.tar.gz"
	check_line packaging/alpine/APKBUILD "builddir=\"\$srcdir/sessd-$SESSD_VERSION\""
	check_line packaging/rpm/sessd.spec "%global project_version $SESSD_VERSION"
	check_line packaging/rpm/sessd.spec "Version:        $SESSD_VERSION"
	check_line packaging/rpm/sessd.spec "$SESSD_VERSION-1"
	check_line packaging/void/srcpkgs/sessd/template "version=$SESSD_VERSION"
	check_line packaging/void/srcpkgs/sessd/template "distfiles=\"sessd-$SESSD_VERSION.tar.gz\""
	check_line packaging/slackware/sessd.SlackBuild "VERSION=\${VERSION:-$SESSD_VERSION}"
	check_line packaging/slackware/sessd.SlackBuild "SRCVER=\${SRCVER:-$SESSD_VERSION}"
	check_line packaging/slackware/doinst.sh "/usr/doc/sessd-$SESSD_VERSION/"
	check_line packaging/debian/changelog "sessd ($SESSD_VERSION)"
	check_line packaging/gentoo/sys-apps/sessd/Manifest "DIST sessd-$SESSD_VERSION.tar.gz"
	check_line packaging/gentoo/sys-apps/sessd/Manifest "EBUILD sessd-$SESSD_VERSION.ebuild"
	check_line packaging/gentoo/sys-apps/sessd/sessd-$SESSD_VERSION.ebuild \
		"SRC_URI=\"sessd-$SESSD_VERSION.tar.gz\""
	check_line packaging/gentoo/sys-apps/sessd/sessd-$SESSD_VERSION.ebuild \
		"S=\"\${WORKDIR}/sessd-$SESSD_VERSION\""

	# CLI golden fixtures.
	check_line tests/fixtures/cli/last2/version.out "last2 (sessd) $SESSD_VERSION"
	check_line tests/fixtures/cli/lastb2/version.out "lastb2 (sessd) $SESSD_VERSION"
	check_line tests/fixtures/cli/lastlog2/version.out "lastlog2 (sessd) $SESSD_VERSION"
	check_line tests/fixtures/cli/who2/version.out "who2 (sessd) $SESSD_VERSION"
	check_line tests/fixtures/tools/inspect/version.out "sessd-inspect (sessd) $SESSD_VERSION"
	check_line tests/fixtures/tools/main-lifecycle/version.out "sessd $SESSD_VERSION"
	check_line tests/fixtures/tools/migrate/version.out "sessd-migrate (sessd) $SESSD_VERSION"

	# Integration scripts: tarball name and `sessd --version` expectation.
	for t in tests/integration/sessd_alpine_package_test.sh \
		tests/integration/sessd_arch_package_test.sh \
		tests/integration/sessd_gentoo_package_test.sh \
		tests/integration/sessd_gentoo_systemd_package_test.sh \
		tests/integration/sessd_rpm_package_test.sh \
		tests/integration/sessd_slackware_package_test.sh \
		tests/integration/sessd_void_package_test.sh; do
		check_line "$t" "sessd-$SESSD_VERSION.tar.gz"
		check_line "$t" "sessd $SESSD_VERSION"
	done
	check_line tests/integration/sessd_package_test.sh "sessd $SESSD_VERSION"
	check_line tests/integration/aarch64_qemu_system_test.sh "sessd $SESSD_VERSION"
	check_line tests/integration/smoke.sh "sessd $SESSD_VERSION"

	# Unit tests and doc prose that embed a literal version.
	check_line tests/unit/test_main.c "sessd $SESSD_VERSION\\n"
	check_line tests/unit/test_clients.py "\"$SESSD_VERSION\""
	check_line tests/unit/test_tools.py "\"$SESSD_VERSION\""
	check_line tests/unit/test_pam.c ", \"$SESSD_VERSION\")"
	check_line tests/unit/test_pam.c "\\\"version\\\":\\\"$SESSD_VERSION\\\"}}"
	check_line docs/development/build.md "sessd-$SESSD_VERSION.tar.gz"
	check_line docs/development/release.md "version: '$SESSD_VERSION'"
	check_line docs/development/release.md "sessd-$SESSD_VERSION.tar.gz"
	check_line docs/packaging/rpm.md "sessd-$SESSD_VERSION.tar.gz"
	check_line docs/packaging/slackware.md "sessd-$SESSD_VERSION.tar.gz"
	check_line INSTALL.md "sessd-$SESSD_VERSION"
	check_line README.md "installpkg /var/tmp/sessd-$SESSD_VERSION"
	check_line docs/operations/upgrade.md "sessd-$SESSD_VERSION"

	# Informational only: these are the values currently in the code. In beta
	# they may change; `check` reports the live values and never blocks on them.
	varlink=$(sed -n 's/^#define SESSD_VARLINK_API_VERSION[[:space:]]*\([0-9]*\).*/\1/p' \
		include/sessd/varlink.h | head -n 1)
	pam_api=$(sed -n 's/^#define SESSD_PAM_REQUIRED_API_VERSION[[:space:]]*\([0-9]*\).*/\1/p' \
		include/sessd/pam_sessd.h | head -n 1)
	db_schema=$(sed -n 's/^#define SESSD_DB_SCHEMA_VERSION[[:space:]]*\([0-9]*\).*/\1/p' \
		include/sessd/db.h | head -n 1)
	pragma_schema=$(sed -n 's/.*PRAGMA user_version[[:space:]]*=[[:space:]]*\([0-9]*\).*/\1/p' \
		src/db_migrate.c | head -n 1)
	printf '\n  CURRENT CONTRACT VERSIONS (beta, subject to change):'
	printf ' SESSD_VARLINK_API_VERSION=%s, SESSD_PAM_REQUIRED_API_VERSION=%s, SESSD_DB_SCHEMA_VERSION=%s\n' \
		"${varlink:-unknown}" "${pam_api:-unknown}" "${db_schema:-unknown}"
	printf '  INFO      db_migrate.c: PRAGMA user_version = %s\n' \
		"${pragma_schema:-unknown}"

	printf '\nchecked %d entries; %s\n' "$checked" \
		"$([ "$fail" -eq 0 ] && echo 'all consistent' || echo 'MISMATCHES FOUND')"
	return "$fail"
}

# Dispatch only when executed, not when sourced by make-dist.sh / check scripts.
# A sourced script keeps the caller's $0 (make-dist.sh, sh, etc.); when executed
# directly $0 is this file, possibly with a relative prefix such as
# `tools/dev/version.sh`. Compare by basename, but exclude `sh`/`bash` so a
# source from a shell whose $0 happens to be "version.sh" cannot dispatch.
case $(basename -- "$0") in
	version.sh)
		case ${1:-check} in
			get)
				case ${2:-} in
					product) printf '%s\n' "$SESSD_VERSION" ;;
					api)     printf '%s\n' "$SESSD_API_VERSION" ;;
					schema)  printf '%s\n' "$SESSD_SCHEMA_VERSION" ;;
					*)
						echo "usage: $0 get product|api|schema | check" >&2
						exit 2
						;;
				esac
				;;
			check)
				version_check
				;;
			*)
				echo "usage: $0 get product|api|schema | check" >&2
				exit 2
				;;
		esac
		;;
esac
