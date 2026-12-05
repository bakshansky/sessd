# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0

# Clients use libc and jansson only. They must not link sessd_core: config,
# logging, UUIDv7, and the SQLite dependency belong to the daemon. Pulling core
# in here would drag sqlite into every installed CLI, so last2 -f links the
# small standalone UUID helper instead.
client_common = static_library(
	'sessd-client-common',
	'client_common.c',
	'client_args.c',
	include_directories: [sessd_source_inc, sessd_build_inc, include_directories('.')],
	dependencies: [jansson_dep],
)

client_incs = [sessd_source_inc, sessd_build_inc, include_directories('.')]

last2_exe = executable(
	'last2',
	'last2.c',
	include_directories: client_incs,
	link_with: [client_common, sessd_varlink_client, sessd_wtmp, sessd_client_uuid],
	dependencies: [jansson_dep],
	install: true,
	install_dir: get_option('bindir'),
)

who2_exe = executable(
	'who2',
	'who2.c',
	include_directories: client_incs,
	link_with: [client_common, sessd_varlink_client],
	dependencies: [jansson_dep],
	install: true,
	install_dir: get_option('bindir'),
)

lastlog2_exe = executable(
	'lastlog2',
	'lastlog2.c',
	include_directories: client_incs,
	link_with: [client_common, sessd_varlink_client],
	dependencies: [jansson_dep],
	install: true,
	install_dir: get_option('bindir'),
)

lastb2_exe = executable(
	'lastb2',
	'lastb2.c',
	include_directories: client_incs,
	link_with: [client_common, sessd_varlink_client, sessd_wtmp, sessd_client_uuid],
	dependencies: [jansson_dep],
	install: true,
	install_dir: get_option('bindir'),
)

install_man(
	'../docs/man/last2.1',
	'../docs/man/who2.1',
	'../docs/man/lastlog2.1',
	'../docs/man/lastb2.1',
)
