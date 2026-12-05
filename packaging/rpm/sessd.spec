# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0

%global project_version 0.1.0

Name:           sessd
Version:        0.1.0
Release:        1%{?dist}
Summary:        Y2038-safe session tracking daemon
License:        MIT OR Apache-2.0
URL:            https://github.com/bakshansky/sessd
Source0:        %{name}-%{project_version}.tar.gz
# Source1-3 are extracted from Source0 in %prep, because rpmbuild requires all
# sources to be declared up front even when they are already in the tarball.
Source1:        sessd.conf
Source2:        README.pam
Source3:        sessd-example

BuildRequires:  gcc
BuildRequires:  libaudit-devel
BuildRequires:  meson
%if 0%{?suse_version}
BuildRequires:  ninja
%else
BuildRequires:  ninja-build
%endif
BuildRequires:  pkgconfig(sqlite3)
BuildRequires:  pkgconfig(jansson)
BuildRequires:  pam-devel
BuildRequires:  pkgconfig(libsystemd)
BuildRequires:  systemd-rpm-macros

Requires(pre):    /usr/sbin/useradd
Requires(post):   systemd
Requires(preun):  systemd
Requires(postun): systemd

%description
sessd records login and logout sessions in a SQLite history database,
exposes the current and historical state over a local Varlink socket,
and provides standalone PID monitoring plus optional systemd-logind
integration.

This package contains the daemon, its systemd service, tmpfiles rules,
and the default configuration.

%package -n libpam-sessd
Summary:        PAM session hook for sessd
Requires:       %{name} = %{version}-%{release}
Requires:       pam

%description -n libpam-sessd
The pam_sessd module records successful logins and logouts in sessd and
optionally observes authentication failures for lastb2. It never denies
a login when the daemon is unavailable.

The package does not modify /etc/pam.d/system-auth. Add the session hook
to the service you want to record as described in README.pam.

%package -n sessd-clients
Summary:        Command-line clients for sessd

%description -n sessd-clients
The last2, who2, lastlog2, and lastb2 clients query the sessd daemon over
the local Varlink socket. last2 and lastb2 also read legacy wtmp/btmp files
offline.

%package -n sessd-tools
Summary:        Migration and inspection tools for sessd

%description -n sessd-tools
sessd-migrate imports legacy binary wtmp/btmp/lastlog files and SQLite
wtmpdb/lastlog2 databases. sessd-inspect opens a sessd database read-only
for offline diagnostics.

%prep
%autosetup -n %{name}-%{project_version}
# Derive auxiliary sources from the release tarball, keeping one source of
# truth; a separate copy in SOURCES would drift on the next release.
cp config/sessd.conf %{SOURCE1}
cp contrib/pam/README.pam %{SOURCE2}
cp contrib/pam/sessd-example %{SOURCE3}
cp %{SOURCE2} README.pam

%build
# Enable audit explicitly so the build does not depend on host headers; the
# default would auto-detect libaudit and change the ABI between machines.
%meson -Dsystemd=enabled -Dpam=enabled -Daudit=enabled -Dtests=false
%meson_build

%install
%meson_install
install -Dpm0644 %{SOURCE1} %{buildroot}%{_sysconfdir}/sessd/sessd.conf
install -Dpm0644 %{SOURCE3} %{buildroot}%{_sysconfdir}/pam.d/sessd-example

%pre
grep -q '^sessd:' /etc/group || groupadd -r sessd || exit 1
grep -q '^sessd:' /etc/passwd || \
	useradd -r -g sessd -d /var/lib/sessd -s /sbin/nologin \
	-c "sessd session state daemon" sessd || exit 1
exit 0

%post
systemd-sysusers %{_sysusersdir}/sessd.conf >/dev/null 2>&1 || :
systemd-tmpfiles --create %{_tmpfilesdir}/sessd.conf >/dev/null 2>&1 || :
install -d -o sessd -g sessd -m 0700 /var/lib/sessd
install -d -o root -g sessd -m 2770 /var/lib/sessd/spool
%systemd_post sessd.service

%preun
%systemd_preun sessd.service

%postun
%systemd_postun_with_restart sessd.service
if [ $1 -eq 0 ]; then
	rm -f /var/lib/sessd/spool/*.json /var/lib/sessd/spool/*.state
	rm -f /var/lib/sessd/history.db /var/lib/sessd/history.db-wal \
		  /var/lib/sessd/history.db-shm /var/lib/sessd/.clean_shutdown
	rmdir /var/lib/sessd/spool /var/lib/sessd 2>/dev/null || :
fi

%post -n libpam-sessd
cat <<'EOF'
libpam-sessd installed the module but did not enable it.

Add the following line to the session stack of the service you want to
record, for example /etc/pam.d/sshd or an authselect profile:

	session optional pam_sessd.so

Do not edit /etc/pam.d/system-auth directly. See
%{_docdir}/libpam-sessd/README.pam for the full instructions,
including the optional authfail pair for lastb2.
EOF

%files
%license LICENSE-MIT LICENSE-APACHE
%doc README.md
%config(noreplace) %{_sysconfdir}/sessd/sessd.conf
%config(noreplace) %{_sysconfdir}/sessd/sessd.conf.example
%config(noreplace) %{_sysconfdir}/apparmor.d/usr.sbin.sessd
%{_sbindir}/sessd
%{_unitdir}/sessd.service
%{_tmpfilesdir}/sessd.conf
%{_sysusersdir}/sessd.conf
%{_mandir}/man8/sessd.8*
%{_mandir}/man5/sessd.conf.5*

%files -n libpam-sessd
%license LICENSE-MIT LICENSE-APACHE
%doc README.pam
%config(noreplace) %{_sysconfdir}/pam.d/sessd-example
%{_libdir}/security/pam_sessd.so
%{_mandir}/man8/pam_sessd.8*

%files -n sessd-clients
%license LICENSE-MIT LICENSE-APACHE
%{_bindir}/last2
%{_bindir}/who2
%{_bindir}/lastlog2
%{_bindir}/lastb2
%{_mandir}/man1/last2.1*
%{_mandir}/man1/who2.1*
%{_mandir}/man1/lastlog2.1*
%{_mandir}/man1/lastb2.1*

%files -n sessd-tools
%license LICENSE-MIT LICENSE-APACHE
%{_sbindir}/sessd-migrate
%{_sbindir}/sessd-inspect
%{_mandir}/man8/sessd-migrate.8*
%{_mandir}/man8/sessd-inspect.8*

%changelog
* Thu Jan 01 1970 I Left The Template In <please-point-and-laugh@maintainer.invalid> - 0.1.0-1
- Initial release.
