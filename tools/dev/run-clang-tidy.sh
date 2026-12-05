#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Run clang-tidy on the C translation units passed by pre-commit.
# A compilation database is mandatory: analysis without the project's real
# include paths and flags produces misleading results.
#
# Formatting is handled by the separate clang-format hook; clang-tidy is run
# without --fix and with FormatStyle: none, so it never invokes clang-format
# internally and fight with the hook over the same lines. Each file is analyzed
# in its own process so one clang crash (third-party plugins do crash) only
# takes down a single translation unit and not the whole tidy run.

set -eu

if [ "$#" -eq 0 ]; then
	exit 0
fi

if [ ! -f build/compile_commands.json ]; then
	echo "clang-tidy: build/compile_commands.json is missing" >&2
	echo "clang-tidy: run 'meson setup build' before committing C sources" >&2
	exit 1
fi

for file in "$@"; do
	clang-tidy -p build --quiet "$file"
done
