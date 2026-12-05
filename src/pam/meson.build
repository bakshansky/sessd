# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0

# PAM never links sessd_core or sessd_daemon: sshd dlopen this module, so our
# own libraries are not guaranteed to be there. Shared utility sources are
# compiled straight into this target instead.

sessd_pam_sources = files(
	'pam_sessd.c',
	'proc_identity.c',
	'spool.c',
	'varlink_client.c',
	'../log.c',
	'../util_string.c',
	'../util_time.c',
	'../util_uuid.c',
)

sessd_pam = static_library(
	'sessd-pam',
	sessd_pam_sources,
	include_directories: [sessd_source_inc, sessd_build_inc, include_directories('.')],
	dependencies: [jansson_dep, pam_dep],
	pic: true,
	c_args: ['-D_GNU_SOURCE', '-fvisibility=hidden'],
)

pam_sessd = shared_library(
	'pam_sessd',
	link_whole: sessd_pam,
	link_with: sessd_varlink_client,
	# PAM modules MUST be named pam_*.so, not libpam_*.so, okey xowboy?
	# Hahaha, you can check it: `ls {/usr,}/lib*/security`
	name_prefix: '',
	dependencies: [jansson_dep, pam_dep],
	install: true,
	install_dir: pamdir,
)

install_man('../../docs/man/pam_sessd.8')
