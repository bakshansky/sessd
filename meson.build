# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0

project(
	'sessd',
	'c',
	version: '0.1.0',
	license: 'MIT OR Apache-2.0',
	meson_version: '>=0.61.0',
	default_options: [
		'c_std=c11',
		'warning_level=3',
		'werror=true',
		'buildtype=debugoptimized',
	],
)

cc = meson.get_compiler('c')

fuzz_enabled = get_option('fuzz')
if fuzz_enabled
	if cc.get_id() != 'clang'
		error('-Dfuzz=true requires Clang; libFuzzer is a Clang runtime')
	endif
	if not cc.has_argument('-fsanitize=fuzzer-no-link')
		error('-Dfuzz=true requires Clang with libFuzzer support')
	endif
	# Instrument only the fuzz-specific archives and harnesses. Applying
	# -fsanitize through add_project_arguments makes Meson warn and would also
	# instrument normal tests/tools that do not need it.
	fuzz_c_args = ['-fsanitize=fuzzer-no-link,address', '-fno-omit-frame-pointer']
	fuzz_link_args = ['-fsanitize=fuzzer,address']
else
	fuzz_c_args = []
	fuzz_link_args = []
endif

sqlite3_dep = dependency('sqlite3', version: '>=3.37')
jansson_dep = dependency('jansson', version: '>=2.13')
audit_requested = get_option('audit')
audit_dep = dependency('audit', required: audit_requested == 'enabled')
audit_usable = audit_requested != 'disabled' and audit_dep.found()
audit_c_args = []
audit_link_deps = []
if audit_usable
	audit_c_args += ['-DHAVE_AUDIT=1']
	audit_link_deps += [audit_dep]
endif
systemd_requested = get_option('systemd')
systemd_dep = dependency('libsystemd', required: systemd_requested == 'enabled')
# Use cc.links() rather than cc.has_function(): has_function() probes a
# compiler builtin first and can report a symbol as present even when the
# installed libsystemd cannot link it (Ubuntu 22.04 + -Wl,--fatal-warnings).
systemd_probe = '''
#include <stddef.h>
#include <stdint.h>
#include <systemd/sd-login.h>
int main(void) {
	char *s = NULL;
	int n = 0;
	uint64_t usec = 0;
	int rc = sd_session_get_username("0", &s);
	rc += sd_session_get_leader("0", &n);
	rc += sd_session_get_start_time("0", &usec);
	return rc < 0 ? 0 : 1;
}
'''
systemd_usable = false
if systemd_requested != 'disabled' and systemd_dep.found()
	systemd_usable = cc.links(systemd_probe, dependencies: systemd_dep)
	if not systemd_usable and systemd_requested == 'enabled'
		error('systemd support requires libsystemd with sd_session_get_username, sd_session_get_leader, and sd_session_get_start_time')
	endif
endif
sessd_daemon_deps = [sqlite3_dep, jansson_dep]
if audit_usable
	sessd_daemon_deps += audit_link_deps
endif
if systemd_usable
	sessd_daemon_deps += [systemd_dep]
endif
pam_requested = get_option('pam')
pam_dep = dependency('pam', required: false)
if not pam_dep.found()
	# Debian's libpam0g-dev ships no pam.pc; the library and headers are still
	# in the default paths.
	pam_dep = cc.find_library('pam', required: false)
endif
pam_usable = pam_requested != 'disabled' and pam_dep.found()
if pam_requested == 'enabled' and not pam_dep.found()
	error('PAM support requested but libpam was not found')
endif
if fuzz_enabled and pam_usable
	if pam_requested == 'enabled'
		error('-Dfuzz=true requires -Dpam=disabled: the PAM module is a shared object and cannot carry the sanitizer runtime')
	endif
	# The fuzz build is an instrumented analysis build, not an installable
	# package. Skip the PAM shared object; no harness needs it. The spool
	# parser is compiled directly into fuzz_spool.
	pam_usable = false
endif
pamdir = get_option('pamdir')
if pamdir == ''
	pamdir = join_paths(get_option('prefix'), get_option('libdir'), 'security')
endif

strict_c_args = [
	# warning_level=3 already pulls in -Wall -Wextra; list the extra checks only,
	# because repeating the implied ones makes Meson warn during setup.
	'-Wpedantic',
	'-Wshadow',
	'-Wconversion',
	'-Wsign-conversion',
	'-Wcast-qual',
	'-Wwrite-strings',
	'-Wstrict-prototypes',
	'-Wmissing-prototypes',
	'-Wold-style-definition',
]
add_project_arguments(strict_c_args, language: 'c')
# C11 hides POSIX.1-2008 and GNU extensions (sigaction(2), nanosleep(2),
# strsignal(3), vsyslog(3), ftello(3),...). Define one feature-test
# macro project-wide instead of scattering _DEFAULT_SOURCE/_GNU_SOURCE across
# individual targets. _GNU_SOURCE subsumes _POSIX_C_SOURCE=200809L and
# _DEFAULT_SOURCE on both glibc and musl.
add_project_arguments('-D_GNU_SOURCE', language: 'c')

# _FORTIFY_SOURCE requires optimization; buildtype=debugoptimized keeps -O2 -g.
# glibc 2.34 introduced _FORTIFY_SOURCE=3; musl and older glibc use level 2.
fortify_level = 2
glibc_supports_fortify_3 = cc.compiles(
	'''
	#include <features.h>
	#if !defined(__GLIBC__) || !__GLIBC_PREREQ(2, 34)
	#error glibc is older than 2.34
	#endif
	''',
	name: 'glibc supports _FORTIFY_SOURCE=3',
)
if glibc_supports_fortify_3
	fortify_level = 3
endif

# _FORTIFY_SOURCE requires optimization. A debug buildtype uses -O0, so keep
# FORTIFY disabled there instead of failing the mandatory -Werror build.
if get_option('buildtype') == 'debug'
	fortify_level = 0
endif

# libtsan intercepts poll(2) to flush queued asynchronous signals when a
# blocking call returns. glibc's fortify wrapper redirects poll to
# __poll_chk, which libtsan does not intercept, so SIGTERM would be queued
# and never delivered while the daemon sleeps in poll. Keep plain libc
# symbols in TSan builds; every other build keeps fortify.
if get_option('b_sanitize').contains('thread')
	fortify_level = 0
endif

# Packaging builds pass the distribution's hardening flags through CFLAGS and
# CPPFLAGS. Keep the distribution's FORTIFY level when it is already present;
# appending a second define after it is a -Werror=redefined failure. Source
# builds without distro flags get the level selected above.
fortify_predefined = run_command(
	'sh', '-c',
	'case " $CFLAGS $CPPFLAGS " in *-D_FORTIFY_SOURCE=*) exit 0;; *) exit 1;; esac',
	check: false,
).returncode() == 0
if not fortify_predefined
	add_project_arguments(
		'-U_FORTIFY_SOURCE',
		'-D_FORTIFY_SOURCE=@0@'.format(fortify_level),
		language: 'c',
	)
endif

# auto and enabled both build the legacy shadow writer; disabled compiles it
# out completely. The header turns the API into no-op macros in that case.
shadow_enabled = get_option('shadow') != 'disabled'
if shadow_enabled
	add_project_arguments('-DHAVE_SHADOW', language: 'c')
endif

if cc.has_argument('-fstack-protector-strong')
	add_project_arguments('-fstack-protector-strong', language: 'c')
endif

if cc.has_link_argument('-Wl,-z,relro,-z,now')
	add_project_link_arguments('-Wl,-z,relro,-z,now', language: 'c')
endif

conf = configuration_data()
conf.set_quoted('SESSD_VERSION_STRING', meson.project_version())
configure_file(
	input: 'include/sessd/sessd-version.h.in',
	output: 'sessd-version.h',
	configuration: conf,
)

sessd_source_inc = include_directories('include')
sessd_build_inc = include_directories('.')

subdir('src')

# Keep the executable at the build root so the documented ./build/sessd
# command work; the static libraries stay in src/meson.build, because moving
# them would change every documented link line.
sessd_exe = executable(
	'sessd',
	'src/main.c',
	include_directories: [sessd_source_inc, sessd_build_inc],
	link_with: [sessd_core, sessd_daemon],
	dependencies: sessd_daemon_deps,
	pie: true,
	install: true,
	install_dir: get_option('sbindir'),
)

# Functional integration tests need a daemon that can run in a rootless CI
# container without capabilities. This binary is never installed; the real
# sessd executable always enforces the non-root/capability contract.
sessd_test_exe = executable(
	'sessd-test',
	'src/main.c',
	include_directories: [sessd_source_inc, sessd_build_inc],
	link_with: [sessd_core, sessd_daemon],
	dependencies: sessd_daemon_deps,
	c_args: ['-DSESSD_TEST_ALLOW_UNPRIVILEGED=1'],
	pie: true,
	install: false,
)

install_man(
	'docs/man/sessd.8',
	'docs/man/sessd.conf.5',
)

install_data(
	'contrib/systemd/sessd.service',
	install_dir: join_paths(get_option('prefix'), 'lib/systemd/system'),
)
install_data(
	'contrib/tmpfiles.d/sessd.conf',
	install_dir: join_paths(get_option('prefix'), 'lib/tmpfiles.d'),
)
install_data(
	'contrib/sysusers.d/sessd.conf',
	install_dir: join_paths(get_option('prefix'), 'lib/sysusers.d'),
)
install_data(
	'config/sessd.conf',
	install_dir: '/etc/sessd',
	rename: 'sessd.conf.example',
)
install_data(
	'contrib/apparmor/usr.sbin.sessd',
	install_dir: join_paths(get_option('sysconfdir'), 'apparmor.d'),
)

subdir('tools')
subdir('clients')
if fuzz_enabled
	subdir('tests/fuzz')
endif

doxygen = find_program('doxygen', required: false)
if doxygen.found()
	# Meson 1.12 removed the run_target workdir keyword. Run doxygen through sh
	# so Doxyfile's relative input/output paths stay rooted at the source tree.
	run_target(
		'docs',
		command: [
			find_program('sh'),
			'-c', 'cd "$0" && shift && exec "$@"',
			meson.project_source_root(),
			doxygen,
			join_paths(meson.project_source_root(), 'Doxyfile'),
		],
	)
endif

if get_option('tests')
	subdir('tests')
endif

summary(
	{
		'Version': meson.project_version(),
		'Build type': get_option('buildtype'),
		'Fortify source': fortify_level,
		'Tests': get_option('tests'),
		'Fuzz': fuzz_enabled,
	},
	section: 'sessd',
)
