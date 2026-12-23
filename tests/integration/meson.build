# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0

sh = find_program('sh')

# Functional tests use the test binary and skip the systemd tests, so they run
# in a plain CI container without CAP_NET_ADMIN. The privilege-gate test below
# is the exception: it needs the real, installed binary to check the capability
# check that a test build cannot exercise.
daemon_exe = sessd_test_exe

if not get_option('b_sanitize').contains('thread')
	test(
		'daemon-detach-golden',
		sh,
		args: [
			join_paths(meson.current_source_dir(), 'daemon_detach_golden.sh'),
			test_daemon_detach.full_path(),
		],
		suite: 'integration',
		timeout: 60,
	)
endif
test(
	'privilege-gate',
	sh,
	args: [
		join_paths(meson.current_source_dir(), 'privilege_gate.sh'),
		sessd_exe.full_path(),
	],
	suite: 'integration',
	timeout: 30,
)

# Static documentation check: the authfail hook is a pure PAM_IGNORE auditor,
# so docs must never recommend the self-lockout `[default=die]` control.
# Runs unconditionally (no privileges, no PAM runtime needed).
test(
	'pam-docs-no-die',
	sh,
	args: [
		join_paths(meson.current_source_dir(), 'pam_docs_no_die.sh'),
	],
	suite: 'integration',
)

# Real PAM stack regression: exit 77 -> Meson SKIP unless explicitly
# enabled. Uses a temp PAM_CONFDIR and pam_start_confdir(); never /etc/pam.d.
test(
	'pam-authfail-stack',
	sh,
	args: [
		join_paths(meson.current_source_dir(), 'pam_authfail_stack.sh'),
		meson.project_build_root(),
	],
	env: {'SESSD_PAM_STACK_TEST': get_option('pam') == 'enabled' ? '1' : '0'},
	suite: 'integration',
	timeout: 60,
)

# The script controls the host's sessd.service, so it can only do real work
# under the systemd VM's sudoers wrapper. Every environment-gated branch
# exits 77, which Meson reports as SKIP instead of a false PASS.
# On the VM the wrapper runs the root-owned systemd_privileges.sh directly
# (no `meson test` under root, so no REGENERATE_BUILD on git-controlled
# meson.build) and sets SESSD_SYSTEMD_TEST=1 itself. The registration below
# is the explicit SKIP case for builds without systemd (including the
# unprivileged coverage lane's skip guard).
if get_option('systemd') == 'disabled'
	test(
		'systemd-privileges',
		sh,
		args: ['-c', 'echo "systemd-privileges: SKIP requires systemd" >&2; exit 77'],
		suite: 'integration',
		timeout: 60,
	)
endif

test(
	'smoke',
	sh,
	args: [
		join_paths(meson.current_source_dir(), 'smoke.sh'),
		daemon_exe.full_path(),
	],
	suite: 'integration',
)

test(
	'varlink-introspect',
	sh,
	args: [
		join_paths(meson.current_source_dir(), 'varlink_introspect.sh'),
		daemon_exe.full_path(),
	],
	suite: 'integration',
	timeout: 60,
)

test_pid_monitor_netlink = executable(
	'test-pid-monitor-netlink',
	'test_pid_monitor_netlink.c',
	include_directories: [sessd_source_inc, sessd_build_inc],
	link_with: [sessd_daemon, sessd_core],
	dependencies: sessd_daemon_deps,
)

test('pid-monitor-netlink', test_pid_monitor_netlink, suite: 'integration')

test(
	'main-lifecycle-golden',
	sh,
	args: [
		join_paths(meson.current_source_dir(), 'main_lifecycle_golden.sh'),
		test_main_lifecycle.full_path(),
	],
	suite: 'integration',
	timeout: 60,
)

test(
	'live-state-golden',
	sh,
	args: [
		join_paths(meson.current_source_dir(), 'live_state_golden.sh'),
		test_live_state.full_path(),
	],
	suite: 'integration',
	timeout: 60,
)

test(
	'inspect-golden',
	sh,
	args: [
		join_paths(meson.current_source_dir(), 'inspect_golden.sh'),
		sessd_migrate_exe.full_path(),
		sessd_inspect_exe.full_path(),
	],
	suite: 'integration',
	timeout: 120,
)

test(
	'migrate-golden',
	sh,
	args: [
		join_paths(meson.current_source_dir(), 'migrate_golden.sh'),
		sessd_migrate_exe.full_path(),
	],
	suite: 'integration',
	timeout: 120,
)

test(
	'inspect-maintenance',
	sh,
	args: [
		join_paths(meson.current_source_dir(), 'inspect_maintenance.sh'),
		sessd_migrate_exe.full_path(),
		sessd_inspect_exe.full_path(),
	],
	suite: 'integration',
	timeout: 120,
)

if python3.found()
	test(
		'reload-sighup',
		python3,
		args: [
			join_paths(meson.current_source_dir(), 'reload_sighup.py'),
			daemon_exe.full_path(),
			join_paths(meson.current_source_dir(), '../helpers/wtmp_check.py'),
		],
		suite: 'integration',
		timeout: 120,
	)

	test(
		'two-phase-kill',
		python3,
		args: [
			join_paths(meson.current_source_dir(), 'two_phase_kill.py'),
			daemon_exe.full_path(),
		],
		suite: 'integration',
		timeout: 180,
	)

	test(
		'tools-integration',
		python3,
		args: [
			join_paths(meson.current_source_dir(), '../unit/test_tools.py'),
			sessd_migrate_exe.full_path(),
			sessd_inspect_exe.full_path(),
		],
		suite: 'integration',
	)

	test(
		'load-throughput',
		python3,
		args: [
			join_paths(meson.current_source_dir(), 'load_throughput.py'),
			daemon_exe.full_path(),
			sessd_inspect_exe.full_path(),
		],
		suite: 'integration',
		timeout: 120,
	)
endif

test(
	'clients-integration',
	sh,
	args: [
		join_paths(meson.current_source_dir(), 'clients.sh'),
		daemon_exe.full_path(),
		last2_exe.full_path(),
		who2_exe.full_path(),
		lastlog2_exe.full_path(),
		lastb2_exe.full_path(),
	],
	suite: 'integration',
	# Meson 0.61 is the support floor and has no test(verbose:), so the
	# cross-check outcome is hidden in the log by default. Run `meson test
	# --verbose` when a failure here needs actual output to diagnose.
)

test(
	'pam-pid-namespace',
	sh,
	args: [
		join_paths(meson.current_source_dir(), 'pam_pid_namespace.sh'),
		meson.project_build_root(),
	],
	suite: 'integration',
	timeout: 120,
	# Meson 0.61 has no test(verbose:), so the script times out loudly and
	# fails when namespace setup is unavailable, forcing the runner to show why.
)

test(
	'last2-golden',
	sh,
	args: [
		join_paths(meson.current_source_dir(), 'last2_golden.sh'),
		daemon_exe.full_path(),
		last2_exe.full_path(),
	],
	suite: 'integration',
	timeout: 60,
)

test(
	'last2-offline-golden',
	sh,
	args: [
		join_paths(meson.current_source_dir(), 'last2_offline_golden.sh'),
		last2_exe.full_path(),
	],
	suite: 'integration',
	timeout: 60,
)

test(
	'lastb2-golden',
	sh,
	args: [
		join_paths(meson.current_source_dir(), 'lastb2_golden.sh'),
		daemon_exe.full_path(),
		lastb2_exe.full_path(),
	],
	suite: 'integration',
	timeout: 60,
)

test(
	'who2-golden',
	sh,
	args: [
		join_paths(meson.current_source_dir(), 'who2_golden.sh'),
		daemon_exe.full_path(),
		who2_exe.full_path(),
	],
	suite: 'integration',
	timeout: 60,
)

test(
	'lastlog2-golden',
	sh,
	args: [
		join_paths(meson.current_source_dir(), 'lastlog2_golden.sh'),
		daemon_exe.full_path(),
		lastlog2_exe.full_path(),
	],
	suite: 'integration',
	timeout: 60,
)

test(
	'db-permissions',
	sh,
	args: [
		join_paths(meson.current_source_dir(), 'db_permissions.sh'),
		daemon_exe.full_path(),
	],
	suite: 'integration',
)

if pam_usable
	pam_latency = executable(
		'pam-latency',
		'pam_latency.c',
		include_directories: [sessd_source_inc, sessd_build_inc],
		dependencies: [pam_dep],
	)

	pam_harness = executable(
		'pam-harness',
		'pam_harness.c',
		include_directories: [sessd_source_inc, sessd_build_inc],
		dependencies: [pam_dep],
	)

	test(
		'chaos-db-corruption',
		sh,
		args: [
			join_paths(meson.current_source_dir(), 'chaos_db_corruption.sh'),
			daemon_exe.full_path(),
			sessd_inspect_exe.full_path(),
			pam_sessd.full_path(),
			pam_harness.full_path(),
			join_paths(meson.current_source_dir(), 'varlink_call.py'),
		],
		suite: 'integration',
	)

	test(
		'chaos-disk-full',
		sh,
		args: [
			join_paths(meson.current_source_dir(), 'chaos_disk_full.sh'),
			daemon_exe.full_path(),
			pam_sessd.full_path(),
			pam_harness.full_path(),
			join_paths(meson.current_source_dir(), 'varlink_call.py'),
		],
		suite: 'integration',
		timeout: 120,
	)
endif
