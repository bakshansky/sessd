# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0

# libFuzzer harnesses. The instrumented archives are built in src/meson.build;
# each executable below adds -fsanitize=fuzzer for the libFuzzer main and the
# fuzzing loop. Keep the flags target-level, not via add_project_arguments:
# that would also instrument clients and tools, which do not need ASan, and
# Meson warns about sanitizer flags set that way. One archive per target also
# lets each harness link only the code it actually calls, so a change in one
# target does not force a relink of all the others.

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

fuzz_pid_monitor = executable(
	'fuzz_pid_monitor',
	'fuzz_pid_monitor.c',
	include_directories: [sessd_source_inc, sessd_build_inc],
	link_with: [sessd_daemon_fuzz, sessd_core_fuzz],
	dependencies: sessd_daemon_deps + audit_link_deps,
	c_args: fuzz_c_args,
	link_args: fuzz_link_args,
)

fuzz_framing = executable(
	'fuzz_framing',
	'fuzz_framing.c',
	include_directories: [sessd_source_inc, sessd_build_inc],
	link_with: [sessd_daemon_fuzz, sessd_core_fuzz],
	dependencies: sessd_daemon_deps,
	c_args: fuzz_c_args,
	link_args: fuzz_link_args,
)

fuzz_cli_args = executable(
	'fuzz_cli_args',
	['fuzz_cli_args.c', '../../clients/client_args.c', '../../clients/client_common.c'],
	include_directories: [sessd_source_inc, sessd_build_inc, include_directories('../../clients')],
	link_with: [sessd_daemon_fuzz, sessd_varlink_client],
	dependencies: [jansson_dep] + audit_link_deps,
	c_args: fuzz_c_args,
	link_args: fuzz_link_args,
)

fuzz_uuid = executable(
	'fuzz_uuid',
	'fuzz_uuid.c',
	include_directories: [sessd_source_inc, sessd_build_inc],
	link_with: sessd_core_fuzz,
	dependencies: audit_link_deps,
	c_args: fuzz_c_args,
	link_args: fuzz_link_args,
)

fuzz_spool_replay = executable(
	'fuzz_spool_replay',
	['fuzz_spool_replay.c', '../../src/pam/spool.c', '../../src/varlink_call.c'],
	include_directories: [sessd_source_inc, sessd_build_inc],
	link_with: sessd_core_fuzz,
	dependencies: [jansson_dep] + audit_link_deps,
	c_args: fuzz_c_args,
	link_args: fuzz_link_args + ['-Wl,--wrap=sessd_time_now_us'],
)

fuzz_pam = executable(
	'fuzz_pam',
	['fuzz_pam.c', '../../src/pam/pam_sessd.c', '../../src/pam/proc_identity.c',
	 '../../src/pam/spool.c'],
	include_directories: [sessd_source_inc, sessd_build_inc, include_directories('../../src/pam')],
	link_with: [sessd_core_fuzz, sessd_varlink_client],
	dependencies: [jansson_dep, pam_dep] + audit_link_deps,
	c_args: fuzz_c_args,
	link_args: fuzz_link_args + [
		'-Wl,--wrap=pam_get_item',
		'-Wl,--wrap=pam_syslog',
	],
)

fuzz_container_identity = executable(
	'fuzz_container_identity',
	['fuzz_container_identity.c', '../../src/pam/proc_identity.c'],
	include_directories: [sessd_source_inc, sessd_build_inc, include_directories('../../src/pam')],
	link_with: sessd_core_fuzz,
	dependencies: audit_link_deps,
	c_args: fuzz_c_args,
	link_args: fuzz_link_args,
)
