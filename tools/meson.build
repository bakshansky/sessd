# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0

tool_common = static_library(
	'sessd-tool-common',
	'tool_common.c',
	include_directories: [sessd_source_inc, sessd_build_inc, include_directories('.')],
)

tool_incs = [sessd_source_inc, sessd_build_inc, include_directories('.')]

sessd_migrate_exe = executable(
	'sessd-migrate',
	'sessd-migrate.c',
	include_directories: tool_incs,
	link_with: [sessd_db, sessd_core, tool_common, sessd_wtmp],
	dependencies: [sqlite3_dep, jansson_dep] + audit_link_deps,
	install: true,
	install_dir: get_option('sbindir'),
)

sessd_inspect_exe = executable(
	'sessd-inspect',
	'sessd-inspect.c',
	include_directories: tool_incs,
	link_with: [sessd_db, sessd_core, tool_common],
	dependencies: [sqlite3_dep, jansson_dep] + audit_link_deps,
	install: true,
	install_dir: get_option('sbindir'),
)

install_man(
	'../docs/man/sessd-migrate.8',
	'../docs/man/sessd-inspect.8',
)
