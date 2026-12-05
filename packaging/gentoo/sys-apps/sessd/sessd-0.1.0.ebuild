# Copyright 2026 Roman Bakshansky
# Distributed under the terms of the GNU General Public License v2

EAPI=8

inherit meson systemd

DESCRIPTION="Y2038-safe session tracking daemon"
HOMEPAGE="https://github.com/bakshansky/sessd"
SRC_URI="sessd-0.1.0.tar.gz"

# Upstream is MIT OR Apache-2.0, but Gentoo's LICENSE field cannot express an
# OR choice, so we declare the permissive side only. Do not "fix" this by
# listing both: that would turn the choice into an AND requirement.
LICENSE="MIT"
SLOT="0"
KEYWORDS="~amd64 ~arm64"
IUSE="pam +systemd"

RDEPEND="
	dev-db/sqlite:3
	dev-libs/jansson
	pam? ( sys-libs/pam )
	systemd? ( sys-apps/systemd )
	!systemd? (
		acct-group/sessd
		acct-user/sessd
	)
"
DEPEND="${RDEPEND}"
BDEPEND="virtual/pkgconfig"

S="${WORKDIR}/sessd-0.1.0"

src_configure() {
	# The project options are combo(auto/enabled/disabled), not booleans.
	local emesonargs=(
		"-Dpam=$(usex pam enabled disabled)"
		"-Dsystemd=$(usex systemd enabled disabled)"
		-Daudit=disabled
		-Dtests=false
	)
	meson_src_configure
}

src_install() {
	meson_src_install

	insinto /etc/sessd
	doins "${S}/config/sessd.conf"

	if use systemd; then
		rm -f "${D}/usr/lib/systemd/system/sessd.service"
		systemd_dounit "${S}/contrib/systemd/sessd.service"
	else
		rm -rf "${D}/usr/lib/systemd" "${D}/usr/lib/tmpfiles.d" "${D}/usr/lib/sysusers.d"
		newinitd "${S}/contrib/openrc/sessd" sessd
	fi

	# Own the state dirs from the package itself: otherwise a fresh install can
	# boot before tmpfiles/account hooks run and the daemon find no spool.
	keepdir /var/lib/sessd /var/lib/sessd/spool
	fowners sessd:sessd /var/lib/sessd
	fperms 0700 /var/lib/sessd
	fowners root:sessd /var/lib/sessd/spool
	fperms 2770 /var/lib/sessd/spool
	keepdir /run/sessd
	fowners sessd:sessd /run/sessd
	fperms 0755 /run/sessd

	if use pam; then
		insinto "/usr/share/doc/${PF}"
		doins "${S}/contrib/pam/README.pam"
		insinto /etc/pam.d
		doins "${S}/contrib/pam/sessd-example"
	fi

	dodoc "${S}/README.md"
}

pkg_prerm() {
	if use systemd; then
		systemctl stop sessd.service >/dev/null 2>&1 || true
	else
		rc-service sessd stop >/dev/null 2>&1 || true
	fi
}

pkg_postrm() {
	if [ -z "${REPLACED_BY_VERSION:-}" ]; then
		rm -rf /var/lib/sessd /run/sessd
	fi
}

pkg_postinst() {
	# Apply sysusers/tmpfiles now: systemd may leave them for the next boot,
	# and a freshly installed service must be startable in this same session.
	if use systemd; then
		if [[ -n ${ROOT:-} && ${ROOT} != / ]]; then
			systemd-sysusers --root="${ROOT}" "${ROOT}/usr/lib/sysusers.d/sessd.conf" || true
			systemd-tmpfiles --root="${ROOT}" --create "${ROOT}/usr/lib/tmpfiles.d/sessd.conf" || true
		else
			systemd-sysusers /usr/lib/sysusers.d/sessd.conf || true
			systemd-tmpfiles --create /usr/lib/tmpfiles.d/sessd.conf || true
		fi
	else
		enewgroup sessd
		enewuser sessd -1 -1 /var/lib/sessd sessd
		# The shadow writer opens wtmp/btmp only when enabled in config, but
		# those files are group-utmp writable. Add sessd here while we still
		# have root, or the writer gets EACCES after the daemon drops to the
		# unprivileged account.
		if getent group utmp >/dev/null 2>&1; then
			gpasswd -a sessd utmp 2>/dev/null || true
		fi
	fi
	install -d -o sessd -g sessd -m 0700 "${ROOT}/var/lib/sessd"
	install -d -o root -g sessd -m 2770 "${ROOT}/var/lib/sessd/spool"
	install -d -o sessd -g sessd -m 0755 "${ROOT}/run/sessd"

	elog "sessd is installed but not enabled automatically."
	if use systemd; then
		elog "Start it with 'systemctl enable --now sessd'."
	else
		elog "Start it with 'rc-update add sessd default && rc-service sessd start'."
	fi
	if use pam; then
		elog "PAM was not modified. See /usr/share/doc/${PF}/README.pam."
	fi
}
