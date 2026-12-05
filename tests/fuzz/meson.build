# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0

# libFuzzer harnesses. The instrumented archives are built in src/meson.build;
# each executable below adds -fsanitize=fuzzer for the libFuzzer main and the
# fuzzing loop. Keep the flags target-level, not via add_project_arguments:
# that would also instrument clients and tools, wich do not need ASan, and
# Meson warns about sanitizer flags set that way. One archive per target also
# let each harness link only the code it actually calls, so a change in one
# target do not force a relink of all the others during the nightly run.

fuzz_wtmp = executable(
	'fuzz_wtmp',
	'fuzz_wtmp.c',
	include_directories: [sessd_source_inc, sessd_build_inc],
	link_with: sessd_wtmp_fuzz,
	c_args: fuzz_c_args,
	link_args: fuzz_link_args,
)

fuzz_spool = executable(
	'fuzz_spool',
	['fuzz_spool.c', '../../src/pam/spool.c'],
	include_directories: [sessd_source_inc, sessd_build_inc],
	link_with: sessd_core_fuzz,
	dependencies: [jansson_dep] + audit_link_deps,
	c_args: fuzz_c_args,
	link_args: fuzz_link_args,
)

fuzz_config = executable(
	'fuzz_config',
	'fuzz_config.c',
	include_directories: [sessd_source_inc, sessd_build_inc],
	link_with: sessd_core_fuzz,
	dependencies: audit_link_deps,
	c_args: fuzz_c_args,
	link_args: fuzz_link_args,
)

fuzz_varlink = executable(
	'fuzz_varlink',
	'fuzz_varlink.c',
	include_directories: [sessd_source_inc, sessd_build_inc],
	link_with: [sessd_daemon_fuzz, sessd_core_fuzz],
	dependencies: sessd_daemon_deps,
	c_args: fuzz_c_args,
	link_args: fuzz_link_args,
)
