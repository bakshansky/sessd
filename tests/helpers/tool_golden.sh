#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Golden-output harness for the sessd command-line tools.
#
# Unlike cli_golden.sh this does not start a daemon: the tool owns its input
# files and database, so spinning up a daemon would only add a moving port and
# a startup race to a test that should be fully deterministic. The caller sets
# TOOL_GOLDEN_CLIENT, TOOL_GOLDEN_NAME, and TOOL_GOLDEN_SOURCE, calls
# tool_golden_init, records cases, and finishes with tool_golden_finish. Text
# is normalized for temporary paths and the byte-growth estimate, which change
# every run; JSON invocations are compared without normalization, so a --json
# case fails on the smallest formatting change instead of hiding behind a
# regex that was meant for the text output.

TOOL_GOLDEN_TMP=""
TOOL_GOLDEN_FAILURES=0
TOOL_GOLDEN_CASES=0

# Update requires TOOL_GOLDEN_UPDATE=1, SESSD_GOLDEN_ALLOW_UPDATE=1, an
# interactive TTY, and no CI/automation marker (detected by variable name).
if [ "${TOOL_GOLDEN_UPDATE:-0}" = "1" ]; then
	tool_golden_ci_markers=$(
		env | grep -E '^(CI|GITHUB_ACTIONS|GITLAB_CI|FORGEJO_ACTIONS|GITEA_ACTIONS|BUILD_ID|BUILD_NUMBER|RUNNER_[A-Za-z0-9_]*|TF_BUILD|BUILDKITE|TRAVIS|CIRCLECI|JENKINS_URL|DRONE|SEMAPHORE|TEAMCITY_VERSION|APPVEYOR|CI_NAME|SESSD_CI)=' || true
	)
	if [ -n "$tool_golden_ci_markers" ]; then
		echo "tool-golden: refusing golden update: CI/automation environment detected" >&2
		printf '%s\n' "$tool_golden_ci_markers" >&2
		exit 1
	fi
	if [ "${SESSD_GOLDEN_ALLOW_UPDATE:-0}" != "1" ]; then
		echo "tool-golden: TOOL_GOLDEN_UPDATE=1 requires explicit SESSD_GOLDEN_ALLOW_UPDATE=1" >&2
		exit 1
	fi
	if [ ! -t 0 ]; then
		echo "tool-golden: golden update requires an interactive TTY ([ -t 0 ])" >&2
		exit 1
	fi
	echo "tool-golden: WARNING rewriting golden fixtures (TOOL_GOLDEN_UPDATE=1, SESSD_GOLDEN_ALLOW_UPDATE=1)" >&2
fi

tool_golden_init() {
	TOOL_GOLDEN_TMP=$(mktemp -d /tmp/sessd-tool-golden.XXXXXX)
	TOOL_GOLDEN_GOLDEN_DIR="$TOOL_GOLDEN_SOURCE/tests/fixtures/tools/$TOOL_GOLDEN_NAME"
	mkdir -p "$TOOL_GOLDEN_TMP/run"
	trap 'rm -rf "$TOOL_GOLDEN_TMP" 2>/dev/null || true' 0 1 2 15
}

tool_golden_normalize() {
	src=$1
	dst=$2
	strict=$3

	if [ "$strict" = "1" ]; then
		if [ "${TOOL_GOLDEN_JSON_HOST_NORMALIZE:-0}" = "1" ]; then
			sed -E \
				-e "s|$TOOL_GOLDEN_TMP|<TMPDIR>|g" \
				-e 's/"db_size_bytes": [0-9]+/"db_size_bytes": <BYTES>/' \
				-e 's/"current_boot_id": "[^"]+"/"current_boot_id": "<BOOT_ID>"/' \
				-e 's/"oldest_boot_id_in_db": "[^"]+"/"oldest_boot_id_in_db": "<BOOT_ID>"/' \
				-e 's/\\n(Tree [0-9]+ page |Page )[0-9]+: /\\n<PAGE>: /g' \
				"$src" >"$dst"
		else
			cp "$src" "$dst"
		fi
		return 0
	fi
	sed -E \
		-e "s|$TOOL_GOLDEN_TMP|<TMPDIR>|g" \
		-e 's/estimated_db_growth = [0-9]+/estimated_db_growth = <BYTES>/' \
		-e 's/^db_size_bytes = [0-9]+$/db_size_bytes = <BYTES>/' \
		-e 's/^current_boot_id = .+$/current_boot_id = <BOOT_ID>/' \
		-e 's/^oldest_boot_id_in_db = .+$/oldest_boot_id_in_db = <BOOT_ID>/' \
		-e 's/^(sessd: \[warn\] logind unavailable: ).*$/\1<ERRNO>/' \
		-e 's/^(sessd: \[warn\] logind not supported: ).*$/\1<ERRNO>/' \
		-e 's/^(sessd: \[warn\] live-state: logind bus unavailable: ).*$/\1<ERRNO>/' \
		-e 's/^(sessd: (logging initialization failed|daemon startup failed): ).*$/\1<ERRNO>/' \
		-e 's/^(logs=(error|warn): (database open failed|database permissions failed|session init failed|live-state init failed|varlink init failed|daemon loop failed|spool replay failed): ).*$/\1<ERRNO>/' \
		-e 's/^(Tree [0-9]+ page |Page )[0-9]+: /<PAGE>: /' \
		-e 's/[[:space:]]+$//' \
		-e '/^profiling:.*/d' \
		-e '/^libgcov profiling error:.*/d' \
		"$src" >"$dst"
}

# tool_golden_compare_file NAME SUFFIX SOURCE
tool_golden_compare_file() {
	name=$1
	suffix=$2
	source=$3

	tool_golden_normalize "$source" "$source.norm" 0
	golden="$TOOL_GOLDEN_GOLDEN_DIR/$name.$suffix"

	if [ "${TOOL_GOLDEN_UPDATE:-0}" = "1" ]; then
		mkdir -p "$TOOL_GOLDEN_GOLDEN_DIR"
		cp "$source.norm" "$golden"
		return 0
	fi
	if ! cmp -s "$source.norm" "$golden"; then
		echo "tool-golden: $TOOL_GOLDEN_NAME/$name.$suffix differs" >&2
		diff -u "$golden" "$source.norm" >&2 || true
		TOOL_GOLDEN_FAILURES=$((TOOL_GOLDEN_FAILURES + 1))
	fi
	return 0
}

tool_golden_case() {
	name=$1
	shift
	TOOL_GOLDEN_CASES=$((TOOL_GOLDEN_CASES + 1))

	out="$TOOL_GOLDEN_TMP/run/$name.out"
	err="$TOOL_GOLDEN_TMP/run/$name.err"
	rcfile="$TOOL_GOLDEN_TMP/run/$name.rc"
	strict=0
	for argument in "$@"; do
		case "$argument" in
		--json | --json=*)
			strict=1
			;;
		esac
	done

	if (
		cd "${TOOL_GOLDEN_WORKDIR:-$PWD}" || exit 1
		TZ=UTC LC_ALL=C LANG=C "$TOOL_GOLDEN_CLIENT" "$@"
	) >"$out" 2>"$err"; then
		echo 0 >"$rcfile"
	else
		echo "$?" >"$rcfile"
	fi

	tool_golden_normalize "$out" "$out.norm" "$strict"
	tool_golden_normalize "$err" "$err.norm" "$strict"

	if [ "${TOOL_GOLDEN_UPDATE:-0}" = "1" ]; then
		mkdir -p "$TOOL_GOLDEN_GOLDEN_DIR"
		cp "$out.norm" "$TOOL_GOLDEN_GOLDEN_DIR/$name.out"
		cp "$err.norm" "$TOOL_GOLDEN_GOLDEN_DIR/$name.err"
		cp "$rcfile" "$TOOL_GOLDEN_GOLDEN_DIR/$name.rc"
		echo "tool-golden: wrote $TOOL_GOLDEN_NAME/$name (exit $(cat "$rcfile"))"
		return 0
	fi

	failed=0
	if ! cmp -s "$out.norm" "$TOOL_GOLDEN_GOLDEN_DIR/$name.out"; then
		echo "tool-golden: $TOOL_GOLDEN_NAME/$name stdout differs" >&2
		diff -u "$TOOL_GOLDEN_GOLDEN_DIR/$name.out" "$out.norm" >&2 || true
		failed=1
	fi
	if ! cmp -s "$err.norm" "$TOOL_GOLDEN_GOLDEN_DIR/$name.err"; then
		echo "tool-golden: $TOOL_GOLDEN_NAME/$name stderr differs" >&2
		diff -u "$TOOL_GOLDEN_GOLDEN_DIR/$name.err" "$err.norm" >&2 || true
		failed=1
	fi
	if ! cmp -s "$rcfile" "$TOOL_GOLDEN_GOLDEN_DIR/$name.rc"; then
		echo "tool-golden: $TOOL_GOLDEN_NAME/$name exit status differs" >&2
		echo "expected: $(cat "$TOOL_GOLDEN_GOLDEN_DIR/$name.rc" 2>/dev/null || echo missing)" >&2
		echo "actual:   $(cat "$rcfile")" >&2
		failed=1
	fi
	if [ "$failed" -ne 0 ]; then
		TOOL_GOLDEN_FAILURES=$((TOOL_GOLDEN_FAILURES + 1))
	fi
}

tool_golden_finish() {
	if [ "${TOOL_GOLDEN_UPDATE:-0}" = "1" ]; then
		echo "tool-golden: $TOOL_GOLDEN_NAME updated $TOOL_GOLDEN_CASES cases"
		return 0
	fi
	if [ "$TOOL_GOLDEN_FAILURES" -ne 0 ]; then
		echo "tool-golden: $TOOL_GOLDEN_NAME failed $TOOL_GOLDEN_FAILURES of $TOOL_GOLDEN_CASES cases" >&2
		return 1
	fi
	echo "tool-golden: $TOOL_GOLDEN_NAME passed $TOOL_GOLDEN_CASES cases"
	return 0
}
