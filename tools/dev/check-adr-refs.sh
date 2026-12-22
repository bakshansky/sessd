#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Local ADR reference + conditional-compilation gate. Not wired into CI by this
# script itself; run manually or through tools/dev/check.sh:
#
#   sh tools/dev/check-adr-refs.sh
#
# Output: one CHECK-ADR-REFS record per finding, then a final
# summary record. Fields are space-separated key=value pairs; the detail field
# is the last one and is double-quoted.
#
#   CHECK-ADR-REFS severity=error rule=<rule> file=<path> line=<n> token=<t> detail="<text>"
#   CHECK-ADR-REFS severity=WARN  rule=<rule> file=<path> line=<n> token=<t> detail="<text>"
#   CHECK-ADR-REFS severity=info  rule=summary result=OK|FAIL findings=<n>
#
# A severity=WARN finding (config-no-envoy) is advisory: it is printed but does
# not affect the exit status. severity=error findings are hard failures.
#
# Rules:
#   adr-stale           - ADR-NNNN has no docs/adr/NNNN-*.md record
#   adr-too-new         - ADR number is above the highest allowed record (0010)
#   adr-in-doxyfile     - ADR-NNNN appears in Doxyfile, which must stay ADR-free
#   ifdef-enum-constant - #ifdef/#ifndef/#if defined() names an enum constant
#                         (preprocessor and enum namespaces are disjoint; the
#                         condition is always false, cf. PROC_EVENT_NONZERO_EXIT)
#   config-no-envoy     - (WARN, non-blocking) #ifdef HAVE_* /
#                         SESSD_TEST_ALLOW_UNPRIVILEGED has neither a
#                         SESSD_TEST_CONFIG(<macro>) envoy in tests/unit/* nor
#                         an LCOV_EXCL comment nearby
#
# Exit status is 1 only if at least one severity=error finding was emitted;
# WARN findings do not change it.

set -eu

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$repo_root"

adr_dir=docs/adr
max_adr=10
findings=0

emit() {
	# emit <rule> <file> <line> <token> <detail>
	printf 'CHECK-ADR-REFS severity=error rule=%s file=%s line=%s token=%s detail="%s"\n' \
		"$1" "$2" "$3" "$4" "$5"
	findings=$((findings + 1))
}

# warn() reports an informational finding: reported as JSON, but it does not
# affect the exit status. Used by the config-no-envoy advisory rule.
warn() {
	# warn <rule> <file> <line> <token> <detail>
	printf 'CHECK-ADR-REFS severity=WARN rule=%s file=%s line=%s token=%s detail="%s"\n' \
		"$1" "$2" "$3" "$4" "$5"
}

summary() {
	printf 'CHECK-ADR-REFS severity=info rule=summary result=%s findings=%s\n' "$1" "$2"
}

# --- ADR reference resolution (kept from the original gate) -----------------
# git grep -o yields just the matched tokens, one per file:line. The loop feeds
# the output through a here-doc so it does not run in a pipeline subshell.
adr_hits=$(git grep -n -o -E 'ADR-[0-9]{4}' -- \
	. ':(exclude)docs/adr/' ':(exclude)tests/fixtures/' || :)

while IFS=: read -r file line token; do
	[ -n "${token:-}" ] || continue
	number=${token#ADR-}

	# Strip leading zeros without depending on bash-style 10# arithmetic.
	n=$number
	while [ "${n#0}" != "$n" ]; do n=${n#0}; done
	[ -n "$n" ] || n=0

	if [ "$n" -gt "$max_adr" ]; then
		emit adr-too-new "$file" "$line" "$token" \
			"ADR numbers above $max_adr are not allowed"
		continue
	fi

	# Match the same NNNN-slug.md naming used by the existing records.
	if ! ls "$adr_dir/$number"-*.md >/dev/null 2>&1; then
		emit adr-stale "$file" "$line" "$token" \
			"no $adr_dir/$number-*.md record"
	fi
done <<EOF
$adr_hits
EOF

# --- Doxyfile must not carry ADR references --------------------------------
# Doxygen output is generated documentation; ADR links belong in docs/**/*.md.
doxy_hits=$(git grep -n -o -E 'ADR-[0-9]{4}' -- Doxyfile || :)

while IFS=: read -r file line token; do
	[ -n "${token:-}" ] || continue
	emit adr-in-doxyfile "$file" "$line" "$token" \
		"ADR references are not allowed in Doxyfile"
done <<EOF
$doxy_hits
EOF

# --- Collect preprocessor conditionals from src/ ---------------------------
# One awk program extracts the symbol tested by #ifdef / #ifndef / #if defined.
awk_cond='
/^[ \t]*#[ \t]*ifn?def[ \t]+[A-Za-z_][A-Za-z0-9_]*/ {
	line=$0
	sub(/^[ \t]*#[ \t]*ifn?def[ \t]+/, "", line)
	split(line, a, /[^A-Za-z0-9_]/)
	print FILENAME ":" FNR ":" a[1]
}
/^[ \t]*#[ \t]*if[ \t]+defined[ \t]*\([ \t]*[A-Za-z_][A-Za-z0-9_]*/ {
	line=$0
	sub(/^[ \t]*#[ \t]*if[ \t]+defined[ \t]*\([ \t]*/, "", line)
	split(line, a, /[^A-Za-z0-9_]/)
	print FILENAME ":" FNR ":" a[1]
}
'
cond_hits=$(find src -type f \( -name '*.c' -o -name '*.h' \) \
	-exec awk "$awk_cond" {} +)

# --- Collect project enum constants ----------------------------------------
# Enumerator names live in the enum namespace; testing one with #ifdef is
# always false. Strip trailing comments so prose inside an enum body cannot
# create a false member.
awk_enum='
function emit_enum_members(s) {
	gsub(/^[ \t]*enum[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]*\{/, "", s)
	gsub(/\}.*/, "", s)
	n=split(s, parts, ",")
	for (i=1; i<=n; ++i) {
		t=parts[i]
		sub(/\/\*.*/, "", t)
		sub(/^[ \t]*/, "", t)
		if (match(t, /^[A-Za-z_][A-Za-z0-9_]*/) && substr(t, 1, RLENGTH) ~ /^[A-Z]/)
			print substr(t, 1, RLENGTH)
	}
}
/^[ \t]*enum[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]*\{/ {
	line=$0
	if (line ~ /\}/) { emit_enum_members(line); in_enum=0 }
	else { in_enum=1 }
	next
}
in_enum && /^[ \t]*\}/ { in_enum=0; next }
in_enum { emit_enum_members($0) }
'
project_enums=$(find include src -type f \( -name '*.c' -o -name '*.h' \) \
	-exec awk "$awk_enum" {} + | sort -u)

# External enum constants that are not visible in our headers but have already
# caused a dead #ifdef in this tree (pid_monitor.c / PROC_EVENT_NONZERO_EXIT).
# Extend this list when another system enum is found being used as a macro.
external_enums='
PROC_EVENT_NONE
PROC_EVENT_EXIT
PROC_EVENT_ACK
PROC_EVENT_NEW
PROC_EVENT_DEL
PROC_EVENT_EXEC
PROC_EVENT_UID
PROC_EVENT_GID
PROC_EVENT_SID
PROC_EVENT_PTRACE
PROC_EVENT_COMM
PROC_EVENT_NONZERO_EXIT
'
all_enums=$(printf '%s\n%s\n' "$project_enums" "$external_enums" \
	| sed '/^$/d' | sort -u)

# --- Rule: no #ifdef on an enum constant -----------------------------------
while IFS=: read -r file line token; do
	[ -n "${token:-}" ] || continue
	if printf '%s\n' "$all_enums" | grep -qFx -- "$token"; then
		emit ifdef-enum-constant "$file" "$line" "$token" \
			"enum constant used as a preprocessor condition"
	fi
done <<EOF
$cond_hits
EOF

# --- Rule: config conditionals need a test envoy or an LCOV_EXCL comment ---
# A test envoy is a SESSD_TEST_CONFIG(<macro>) marker in tests/unit/*. When a
# configuration cannot be exercised there, the author must say so explicitly
# with an LCOV_EXCL comment next to the conditional.
marker_args=$((find tests/unit -type f -name '*.c' \
	-exec grep -h -E 'SESSD_TEST_CONFIG[[:space:]]*\(' {} + 2>/dev/null || :) \
	| sed -E 's/.*SESSD_TEST_CONFIG[[:space:]]*\(([^)]*)\).*/\1/')

while IFS=: read -r file line token; do
	[ -n "${token:-}" ] || continue
	case "$token" in
	HAVE_* | SESSD_TEST_ALLOW_UNPRIVILEGED) ;;
	*) continue ;;
	esac

	if printf '%s\n' "$marker_args" | grep -qwF -- "$token"; then
		continue
	fi

	# An explicit LCOV_EXCL comment within three lines of the conditional
	# documents why the branch is intentionally outside coverage.
	if [ "$line" -gt 3 ]; then
		start=$((line - 3))
	else
		start=1
	fi
	end=$((line + 3))
	if sed -n "${start},${end}p" "$file" | grep -q 'LCOV_EXCL'; then
		continue
	fi

	warn config-no-envoy "$file" "$line" "$token" \
		"no SESSD_TEST_CONFIG($token) in tests/unit and no LCOV_EXCL comment near the conditional"
done <<EOF
$cond_hits
EOF

if [ "$findings" -gt 0 ]; then
	summary FAIL "$findings"
	exit 1
fi

summary OK 0
exit 0
