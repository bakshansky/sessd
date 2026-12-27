# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0

# glibc exposes open64() and __open64_2(); musl defines only open(). The
# --wrap=... linker flags must match symbols that actually exist in libc,
# otherwise ld fails with "undefined reference to open64" under musl.
glibc_open64 = cc.links('#define _GNU_SOURCE\n#include <fcntl.h>\nint main(void) { return open64("", O_RDONLY); }')
glibc_open64_wraps = []
if glibc_open64
	glibc_open64_wraps = ['-Wl,--wrap=open64', '-Wl,--wrap=__open64_2']
endif

test_log = executable(
	'test-log',
	'test_log.c',
	include_directories: [sessd_source_inc, sessd_build_inc],
	link_with: sessd_core,
	dependencies: [dependency('threads')] + audit_link_deps,
	c_args: audit_c_args,
	link_args: ['-Wl,--wrap=vsyslog', '-Wl,--wrap=__vsyslog_chk', '-Wl,--wrap=syslog',
							'-Wl,--wrap=__syslog_chk', '-Wl,--wrap=audit_open',
							'-Wl,--wrap=audit_log_user_message', '-Wl,--wrap=audit_close'],
)

test('log', test_log, suite: 'unit')

test_cli = executable(
	'test-cli',
	'test_cli.c',
	include_directories: [sessd_source_inc, sessd_build_inc],
	link_with: sessd_daemon,
	dependencies: sessd_daemon_deps,
)

test('cli', test_cli, suite: 'unit')

test_main = executable(
	'test-main',
	'test_main.c',
	include_directories: [sessd_source_inc, sessd_build_inc],
	link_with: sessd_daemon,
	dependencies: sessd_daemon_deps,
)

test('cli-main', test_main, args: [sessd_exe.full_path()], suite: 'unit')

test_main_lifecycle = executable(
	'test-main-lifecycle',
	'main_lifecycle_entry.c',
	'test_main_lifecycle.c',
	c_args: ['-Wno-missing-prototypes'],
	include_directories: [sessd_source_inc, sessd_build_inc],
	link_with: [sessd_daemon, sessd_core],
	dependencies: sessd_daemon_deps,
	link_args: [
		'-Wl,--wrap=prctl',
		'-Wl,--wrap=getresuid',
		'-Wl,--wrap=getresgid',
		'-Wl,--wrap=open64',
		'-Wl,--wrap=read',
		'-Wl,--wrap=__read_chk',
		'-Wl,--wrap=sessd_config_load',
		'-Wl,--wrap=daemon_detach',
		'-Wl,--wrap=sessd_log_init',
		'-Wl,--wrap=sessd_log_shutdown',
		'-Wl,--wrap=sessd_log_error',
		'-Wl,--wrap=sessd_log_warn',
		'-Wl,--wrap=sessd_log_info',
		'-Wl,--wrap=sessd_log_debug',
		'-Wl,--wrap=sessd_db_open',
		'-Wl,--wrap=sessd_db_session_close_all_open',
		'-Wl,--wrap=sessd_db_close',
		'-Wl,--wrap=sessd_session_init',
		'-Wl,--wrap=sessd_session_configure_db_health',
		'-Wl,--wrap=sessd_live_state_init',
		'-Wl,--wrap=sessd_live_state_destroy',
		'-Wl,--wrap=sessd_daemon_spool_replay',
		'-Wl,--wrap=sessd_pid_monitor_init',
		'-Wl,--wrap=sessd_pid_monitor_destroy',
		'-Wl,--wrap=sessd_varlink_server_init',
		'-Wl,--wrap=sessd_varlink_server_drain',
		'-Wl,--wrap=sessd_varlink_server_destroy',
		'-Wl,--wrap=daemon_run',
	] + glibc_open64_wraps,
)

# TSan cannot follow daemon_detach's double-fork/setsid reliably. The
# event-loop tests below must always run under TSan: they are the only guard
# for the threads added to daemon_run.
if not get_option('b_sanitize').contains('thread')
	test_daemon_detach = executable(
		'test-daemon-detach',
		'test_daemon_detach.c',
		include_directories: [sessd_source_inc, sessd_build_inc],
		link_with: [sessd_core, sessd_daemon],
		dependencies: sessd_daemon_deps,
		link_args: [
			'-Wl,--wrap=fork',
			'-Wl,--wrap=setsid',
			'-Wl,--wrap=dup2',
			'-Wl,--wrap=write',
			'-Wl,--wrap=open',
			'-Wl,--wrap=__open_2',
			'-Wl,--wrap=poll',
			'-Wl,--wrap=__poll_chk',
		] + glibc_open64_wraps,
	)

endif

test_daemon_run = executable(
	'test-daemon-run',
	'test_daemon_run.c',
	include_directories: [sessd_source_inc, sessd_build_inc],
	link_with: [sessd_core, sessd_daemon],
	dependencies: sessd_daemon_deps,
	link_args: [
		'-Wl,--wrap=pipe',
		'-Wl,--wrap=poll',
		'-Wl,--wrap=__poll_chk',
	],
)

test('daemon-run', test_daemon_run, suite: 'unit', timeout: 300)

test_main_helpers = executable(
	'test-main-helpers',
	'test_main_helpers.c',
	c_args: ['-Wno-missing-prototypes'],
	include_directories: [sessd_source_inc, sessd_build_inc],
	link_with: [sessd_daemon, sessd_core],
	dependencies: sessd_daemon_deps,
	link_args: [
		'-Wl,--wrap=read',
		'-Wl,--wrap=__read_chk',
		'-Wl,--wrap=close',
		'-Wl,--wrap=prctl',
		'-Wl,--wrap=sessd_log_fatal',
	],
)

test('main-helpers', test_main_helpers, suite: 'unit')

test_dispatch = executable(
	'test-dispatch',
	'test_dispatch.c',
	include_directories: [sessd_source_inc, sessd_build_inc, include_directories('../../src/varlink')],
	link_with: [sessd_daemon, sessd_core],
	dependencies: sessd_daemon_deps,
	link_args: [
		'-Wl,--wrap=json_object',
		'-Wl,--wrap=json_array',
		'-Wl,--wrap=json_string',
	],
)

test('dispatch', test_dispatch, suite: 'unit')



test_db = executable(
	'test-db',
	'test_db.c',
	include_directories: [sessd_source_inc, sessd_build_inc, include_directories('../../src')],
	link_with: [sessd_daemon, sessd_core],
	dependencies: sessd_daemon_deps,
	link_args: [
		'-Wl,--wrap=calloc',
		'-Wl,--wrap=realloc',
		'-Wl,--wrap=sqlite3_busy_timeout',
		'-Wl,--wrap=sqlite3_open_v2',
		'-Wl,--wrap=sqlite3_exec',
		'-Wl,--wrap=sqlite3_step',
		'-Wl,--wrap=sqlite3_prepare_v2',
		'-Wl,--wrap=sqlite3_bind_text',
		'-Wl,--wrap=sqlite3_bind_int',
		'-Wl,--wrap=sqlite3_bind_int64',
		'-Wl,--wrap=sqlite3_bind_null',
	],
)

test('db', test_db, suite: 'unit', timeout: 180)

test_util = executable(
	'test-util',
	'test_util.c',
	include_directories: [sessd_source_inc, sessd_build_inc],
	link_with: sessd_core,
	dependencies: [dependency('threads')] + audit_link_deps,
	link_args: ['-Wl,--wrap=clock_gettime'],
)

test('util', test_util, suite: 'unit')

test_util_wtmp = executable(
	'test-util-wtmp',
	'test_util_wtmp.c',
	include_directories: [sessd_source_inc, sessd_build_inc],
	link_with: sessd_wtmp,
	link_args: ['-Wl,--wrap=malloc', '-Wl,--wrap=ferror'],
)

test(
	'util-wtmp',
	test_util_wtmp,
	args: [join_paths(meson.current_source_dir(), '../fixtures/wtmp')],
	suite: 'unit',
)

test_session = executable(
	'test-session',
	'test_session.c',
	include_directories: [sessd_source_inc, sessd_build_inc],
	link_with: [sessd_daemon, sessd_core],
	dependencies: sessd_daemon_deps,
)

test('session', test_session, suite: 'unit')

# Property / state-machine / fault-injection tests. Each target is isolated:
# linker --wrap flags are target-level, so two harnesses that wrap the same
# symbol never share an executable.
test_session_sm = executable(
	'test-session-sm',
	'test_session_sm.c',
	include_directories: [sessd_source_inc, sessd_build_inc, include_directories('../../src')],
	link_with: [sessd_daemon, sessd_core],
	dependencies: sessd_daemon_deps,
)
test('session-sm', test_session_sm, suite: 'unit')

test_db_fault_sweep = executable(
	'test-db-fault-sweep',
	'test_db_fault_sweep.c',
	include_directories: [sessd_source_inc, sessd_build_inc, include_directories('../../src')],
	link_with: [sessd_daemon, sessd_core],
	dependencies: sessd_daemon_deps,
	link_args: [
		'-Wl,--wrap=sqlite3_prepare_v2',
		'-Wl,--wrap=sqlite3_bind_text',
		'-Wl,--wrap=sqlite3_bind_int',
		'-Wl,--wrap=sqlite3_bind_int64',
		'-Wl,--wrap=sqlite3_bind_null',
		'-Wl,--wrap=sqlite3_step',
		'-Wl,--wrap=sqlite3_exec',
	],
)
test('db-fault-sweep', test_db_fault_sweep, suite: 'unit')

test_degraded_axioms = executable(
	'test-degraded-axioms',
	'test_degraded_axioms.c',
	include_directories: [sessd_source_inc, sessd_build_inc, include_directories('../../src/varlink')],
	link_with: [sessd_daemon, sessd_core],
	dependencies: sessd_daemon_deps,
	link_args: ['-Wl,--wrap=sqlite3_step'],
)
test('degraded-axioms', test_degraded_axioms, suite: 'unit')

test_config_property = executable(
	'test-config-property',
	'test_config_property.c',
	include_directories: [sessd_source_inc, sessd_build_inc],
	link_with: sessd_core,
	dependencies: audit_link_deps,
)
test('config-property', test_config_property, suite: 'unit')

test_time_skew = executable(
	'test-time-skew',
	'test_time_skew.c',
	include_directories: [sessd_source_inc, sessd_build_inc, include_directories('../../src')],
	link_with: [sessd_daemon, sessd_core, sessd_wtmp, sessd_varlink_client],
	dependencies: sessd_daemon_deps + audit_link_deps,
	link_args: ['-Wl,--wrap=clock_gettime'],
)
test('time-skew', test_time_skew, suite: 'unit')

test_toctou_paths = executable(
	'test-toctou-paths',
	'test_toctou_paths.c',
	include_directories: [sessd_source_inc, sessd_build_inc, include_directories('../../src')],
	link_with: [sessd_daemon, sessd_core],
	dependencies: sessd_daemon_deps,
	link_args: [
		'-Wl,--wrap=open',
		'-Wl,--wrap=__open_2',
		'-Wl,--wrap=lstat',
		'-Wl,--wrap=lstat64',
		'-Wl,--wrap=chmod',
		'-Wl,--wrap=bind',
		'-Wl,--wrap=link',
	] + glibc_open64_wraps,
)
tsan_toctou_env = get_option('b_sanitize').contains('thread') ? {
	'SESSD_TEST_SANITIZER_NO_TOCTOU': '1',
} : {}
test('toctou-paths', test_toctou_paths, suite: 'unit', env: tsan_toctou_env)

test_signal_races = executable(
	'test-signal-races',
	'test_signal_races.c',
	include_directories: [sessd_source_inc, sessd_build_inc, include_directories('../../src')],
	link_with: [sessd_daemon, sessd_core, sessd_varlink_client],
	dependencies: sessd_daemon_deps + audit_link_deps,
	link_args: [
		'-Wl,--wrap=pipe',
		'-Wl,--wrap=poll',
		'-Wl,--wrap=__poll_chk',
		'-Wl,--wrap=read',
		'-Wl,--wrap=__read_chk',
		'-Wl,--wrap=malloc',
		'-Wl,--wrap=strsignal',
		'-Wl,--wrap=sessd_log_info',
	],
)
sanitizer_sigbus_env = get_option('b_sanitize') == 'none' ? {} : {
	'SESSD_TEST_SANITIZER_NO_SIGBUS': '1',
}
test('signal-races', test_signal_races, suite: 'unit', env: sanitizer_sigbus_env, timeout: 120)

test_varlink_frame_sm = executable(
	'test-varlink-frame-sm',
	'test_varlink_frame_sm.c',
	include_directories: [sessd_source_inc, sessd_build_inc],
	link_with: [sessd_daemon, sessd_core, sessd_varlink_client],
	dependencies: sessd_daemon_deps,
)
test('varlink-frame-sm', test_varlink_frame_sm, suite: 'unit')

test_live_state_dedup = executable(
	'test-live-state-dedup',
	'test_live_state_dedup.c',
	include_directories: [sessd_source_inc, sessd_build_inc],
	link_with: [sessd_daemon, sessd_core],
	dependencies: sessd_daemon_deps,
)
test('live-state-dedup', test_live_state_dedup, suite: 'unit')

test_wtmp_property = executable(
	'test-wtmp-property',
	'test_wtmp_property.c',
	include_directories: [sessd_source_inc, sessd_build_inc],
	link_with: sessd_wtmp,
)
test('wtmp-property', test_wtmp_property, suite: 'unit')

test_container_identity_property = executable(
	'test-container-identity-property',
	['test_container_identity_property.c', '../../src/pam/proc_identity.c'],
	include_directories: [sessd_source_inc, sessd_build_inc, include_directories('../../src/pam')],
	link_with: sessd_core,
	dependencies: audit_link_deps,
)
test('container-identity-property', test_container_identity_property, suite: 'unit')

test_cleanup_property = executable(
	'test-cleanup-property',
	'test_cleanup_property.c',
	include_directories: [sessd_source_inc, sessd_build_inc, include_directories('../../src')],
	link_with: [sessd_daemon, sessd_core, sessd_varlink_client],
	dependencies: sessd_daemon_deps,
	link_args: [
		'-Wl,--wrap=malloc',
		'-Wl,--wrap=calloc',
		'-Wl,--wrap=realloc',
		'-Wl,--wrap=free',
		'-Wl,--wrap=open',
		'-Wl,--wrap=close',
		'-Wl,--wrap=fopen',
		'-Wl,--wrap=fopen64',
		'-Wl,--wrap=fclose',
		'-Wl,--wrap=socket',
		'-Wl,--wrap=sqlite3_prepare_v2',
		'-Wl,--wrap=sqlite3_finalize',
		'-Wl,--wrap=json_array',
		'-Wl,--wrap=json_object',
		'-Wl,--wrap=json_integer',
		'-Wl,--wrap=json_string',
		'-Wl,--wrap=json_pack',
		'-Wl,--wrap=json_loads',
		'-Wl,--wrap=json_delete',
	] + glibc_open64_wraps,
)
test('cleanup-property', test_cleanup_property, suite: 'unit')

test_util_million = executable(
	'test-util-million',
	'test_util.c',
	include_directories: [sessd_source_inc, sessd_build_inc],
	link_with: sessd_core,
	dependencies: [dependency('threads')] + audit_link_deps,
	c_args: ['-DSESSD_UUID_TEST_COUNT=1000000U'],
	link_args: ['-Wl,--wrap=clock_gettime'],
)

test('util-million', test_util_million, suite: 'unit-heavy')

test_config = executable(
	'test-config',
	'test_config.c',
	include_directories: [sessd_source_inc, sessd_build_inc],
	link_with: sessd_core,
	dependencies: audit_link_deps,
)

test('config', test_config, suite: 'unit')

test_varlink = executable(
	'test-varlink',
	'test_varlink.c',
	include_directories: [sessd_source_inc, sessd_build_inc, include_directories('../../src/varlink')],
	link_with: [sessd_daemon, sessd_core],
	dependencies: sessd_daemon_deps,
)

test('varlink', test_varlink, suite: 'unit')

test_pid_monitor = executable(
	'test-pid-monitor',
	'test_pid_monitor.c',
	include_directories: [sessd_source_inc, sessd_build_inc],
	link_with: [sessd_daemon, sessd_core],
	dependencies: sessd_daemon_deps,
)

test('pid-monitor', test_pid_monitor, suite: 'unit')

test_maintenance = executable(
	'test-maintenance',
	'test_maintenance.c',
	include_directories: [sessd_source_inc, sessd_build_inc],
	link_with: [sessd_daemon, sessd_core],
	dependencies: sessd_daemon_deps,
)

test('maintenance', test_maintenance, suite: 'unit')

if pam_usable
	if cc.has_function('pam_start_confdir', dependencies: [pam_dep])
		test_pam_stack = executable(
			'test-pam-stack',
			'test_pam_stack.c',
			include_directories: [sessd_source_inc, sessd_build_inc],
			dependencies: [pam_dep],
		)

		test(
			'pam-stack',
			test_pam_stack,
			args: [pam_sessd.full_path()],
			suite: 'unit',
		)
	endif

	test_pam = executable(
		'test-pam',
		'test_pam.c',
		include_directories: [sessd_source_inc, sessd_build_inc],
		link_with: [sessd_pam, sessd_varlink_client],
		dependencies: [jansson_dep, pam_dep],
	)

	test('pam', test_pam, suite: 'unit')

	# PAM contract/property suite (authfail, logout ID truth
	# table, spool tri-state, PID provenance, replay budget, RUSER log
	# injection). Own wrap set -> isolated executable.
	test_pam_contract_property = executable(
		'test-pam-contract-property',
		'test_pam_contract_property.c',
		include_directories: [sessd_source_inc, sessd_build_inc, include_directories('../../src/pam')],
		link_with: [sessd_pam, sessd_varlink_client],
		dependencies: [jansson_dep, pam_dep],
		link_args: [
			'-Wl,--wrap=fsync',
			'-Wl,--wrap=open',
			'-Wl,--wrap=__open_2',
			'-Wl,--wrap=link',
			'-Wl,--wrap=pam_syslog',
			'-Wl,--wrap=sessd_spool_remove',
			'-Wl,--wrap=json_object',
			'-Wl,--wrap=json_string',
		] + glibc_open64_wraps,
	)
	test('pam-contract-property', test_pam_contract_property, suite: 'unit')
endif

test_spool_replay = executable(
	'test-spool-replay',
	'test_spool_replay.c',
	include_directories: [sessd_source_inc, sessd_build_inc],
	link_with: [sessd_daemon, sessd_core],
	dependencies: sessd_daemon_deps,
	link_args: [
		'-Wl,--wrap=link',
		'-Wl,--wrap=rename',
	],
)

test('spool-replay', test_spool_replay, suite: 'unit')

test_client_common = executable(
	'test-client-common',
	'test_client_common.c',
	include_directories: [sessd_source_inc, sessd_build_inc, include_directories('../../clients')],
	link_with: [client_common, sessd_varlink_client],
	dependencies: [jansson_dep],
)

test('client-common', test_client_common, suite: 'unit')

test_client_timestamp = executable(
	'test-client-timestamp',
	'test_client_timestamp.c',
	include_directories: [sessd_source_inc, sessd_build_inc, include_directories('../../clients')],
	link_with: [client_common, sessd_varlink_client],
	dependencies: [jansson_dep],
)

test('client-timestamp', test_client_timestamp, suite: 'unit')

python3 = find_program('python3', required: false)

harness_probe = executable(
	'harness-probe',
	'harness_probe.c',
	include_directories: [sessd_source_inc, sessd_build_inc],
)
if python3.found()
	test(
		'clients',
		python3,
		args: [
			files('test_clients.py'),
			last2_exe.full_path(),
			who2_exe.full_path(),
			lastlog2_exe.full_path(),
			lastb2_exe.full_path(),
		],
		suite: 'unit',
	)

	test(
		'harness-meta',
		python3,
		args: [files('test_harness_meta.py'), harness_probe.full_path()],
		suite: 'unit',
	)

	test(
		'ux-contract',
		python3,
		args: [
			files('test_ux_contract.py'),
			sessd_exe.full_path(),
			last2_exe.full_path(),
			who2_exe.full_path(),
			lastlog2_exe.full_path(),
			lastb2_exe.full_path(),
			sessd_inspect_exe.full_path(),
			sessd_migrate_exe.full_path(),
		],
		suite: 'unit',
		timeout: 60,
	)

	test(
		'docs-contract',
		python3,
		args: [files('test_docs_contract.py'), meson.project_source_root()],
		suite: 'unit',
	)
endif

test_live_state = executable(
	'test-live-state',
	'test_live_state.c',
	include_directories: [sessd_source_inc, sessd_build_inc],
	link_with: [sessd_daemon, sessd_core],
	dependencies: sessd_daemon_deps,
)

test('live-state', test_live_state, suite: 'unit')
