# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0

sessd_core_sources = files(
	'config.c',
	'log.c',
	'util_time.c',
	'util_string.c',
	'util_uuid.c',
)

# sessd_core contains only code shared by the daemon and administrative tools.
# PAM and clients never link it, because pulling it in would drag SQLite into
# processes that only need a handful of string helpers. See ADR-0007.
sessd_core = static_library(
	'sessd-core',
	sessd_core_sources,
	include_directories: [sessd_source_inc, sessd_build_inc],
	# vsyslog(3) is a glibc extension hidden by -std=c11 unless _DEFAULT_SOURCE
	# is defined. Keep the feature-test macro on this target, not in the source.
	c_args: ['-fPIE', '-D_DEFAULT_SOURCE'] + audit_c_args,
)

# Legacy wtmp decoding and login/logout pairing. Clients and tools share this
# archive, so it must stay on libc alone; it never links sessd_core, which
# would make a simple "who" call carry the daemon's whole runtime.
sessd_wtmp = static_library(
	'sessd-wtmp',
	'util_wtmp.c',
	'util_string.c',
	include_directories: [sessd_source_inc, sessd_build_inc],
)

# util_uuid.c is already part of sessd_core for the daemon and tools. Clients
# cannot link sessd_core, so the deterministic UUIDv5 helper is also built as a
# standalone archive for last2 -f. The two copies are never linked together.
sessd_client_uuid = static_library(
	'sessd-client-uuid',
	'util_uuid.c',
	include_directories: [sessd_source_inc, sessd_build_inc],
)

# Shared NUL-framed Varlink client used by PAM and the CLI clients. It
# depends on libc and jansson only; pulling in sessd_core would force those
# processes to link SQLite for no reason.
sessd_varlink_client = static_library(
	'sessd-varlink-client',
	'varlink_call.c',
	include_directories: [sessd_source_inc, sessd_build_inc],
	dependencies: [jansson_dep],
	c_args: ['-fvisibility=hidden'],
)

# Generate the header from the protocol docs so introspection cannot drift
# into describing methods the server does not actually implement.
varlink_idl_gen = find_program('../tools/dev/gen_varlink_idl.py')
varlink_idl = custom_target(
	'varlink-idl',
	input: [
		files('../docs/protocol.varlink'),
		files('../docs/service.varlink'),
	],
	output: 'varlink_idl.h',
	command: [varlink_idl_gen, '@INPUT0@', '@INPUT1@', '@OUTPUT@'],
)

# Database layer: SQLite only. Tools and the daemon link this archive; it
# must never depend on session, varlink, live-state, or daemon code.
sessd_db = static_library(
	'sessd-db',
	files('db.c', 'db_migrate.c'),
	include_directories: [sessd_source_inc, sessd_build_inc],
	dependencies: [sqlite3_dep],
	link_with: sessd_core,
)

sessd_daemon_sources = files(
	'cli.c',
	'daemon.c',
	'live_state.c',
	'maintenance.c',
	'pam/spool.c',
	'spool_replay.c',
	'pid_monitor.c',
	'session.c',
	'varlink/varlink_dispatch.c',
	'varlink/varlink_server.c',
)
sessd_daemon_sources += varlink_idl

daemon_c_args = ['-fPIE', '-D_GNU_SOURCE']
if systemd_usable
	sessd_daemon_sources += files('live_state_systemd.c')
	daemon_c_args += ['-DHAVE_SYSTEMD']
endif
if shadow_enabled
	sessd_daemon_sources += files('shadow.c')
endif

# sessd_daemon contains daemon-only code. Admin tools, PAM, and clients never
# link it; the boundary matters because the daemon owns the event loop and
# privileged state that a helper must not even be able to reference.
sessd_daemon = static_library(
	'sessd-daemon',
	sessd_daemon_sources,
	include_directories: [sessd_source_inc, sessd_build_inc, include_directories('.'),
												include_directories('varlink')],
	dependencies: sessd_daemon_deps,
	link_with: [sessd_db, sessd_core],
	# struct ucred/SO_PEERCRED on glibc and musl.
	c_args: daemon_c_args,
)

if pam_usable
	subdir('pam')
endif

if fuzz_enabled
	# Fuzz-only instrumented archives. Keeping these separate from the normal
	# targets avoids sanitizer flags in add_project_arguments (which Meson warns
	# about) and avoids instrumenting tests, clients, and tools that do not need
	# ASan. The source lists are identical to the production archives.
	sessd_core_fuzz = static_library(
		'sessd-core-fuzz',
		sessd_core_sources,
		include_directories: [sessd_source_inc, sessd_build_inc],
		c_args: ['-fPIE', '-D_DEFAULT_SOURCE'] + fuzz_c_args + audit_c_args,
	)

	sessd_wtmp_fuzz = static_library(
		'sessd-wtmp-fuzz',
		files('util_wtmp.c', 'util_string.c'),
		include_directories: [sessd_source_inc, sessd_build_inc],
		c_args: fuzz_c_args,
	)

	sessd_db_fuzz = static_library(
		'sessd-db-fuzz',
		files('db.c', 'db_migrate.c'),
		include_directories: [sessd_source_inc, sessd_build_inc],
		dependencies: [sqlite3_dep],
		link_with: sessd_core_fuzz,
		c_args: fuzz_c_args,
	)

	sessd_daemon_fuzz = static_library(
		'sessd-daemon-fuzz',
		sessd_daemon_sources,
		include_directories: [sessd_source_inc, sessd_build_inc, include_directories('.'),
													include_directories('varlink')],
		dependencies: sessd_daemon_deps,
		link_with: [sessd_db_fuzz, sessd_core_fuzz],
		c_args: daemon_c_args + fuzz_c_args,
	)
endif
