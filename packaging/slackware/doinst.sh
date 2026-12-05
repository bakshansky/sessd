#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Install/upgrade script for the Slackware sessd package.

config() {
	NEW="$1"
	OLD="$(dirname "$NEW")/$(basename "$NEW" .new)"
	if [ ! -r "$OLD" ]; then
		mv "$NEW" "$OLD"
	fi
}

config etc/sessd/sessd.conf.new

chmod 0755 etc/rc.d/rc.sessd

if ! grep -q '^sessd:' etc/group 2>/dev/null; then
	groupadd -r sessd || exit 1
fi
if ! grep -q '^sessd:' etc/passwd 2>/dev/null; then
	useradd -r -g sessd -d /var/lib/sessd -s /sbin/nologin \
		-c "sessd session state daemon" sessd || exit 1
fi
# Shadow writer access for wtmp/btmp; without utmp membership sessd can read
# the files but cannot append to them, so legacy sessions go unrecorded.
if grep -q '^utmp:' etc/group 2>/dev/null; then
	usermod -aG utmp sessd 2>/dev/null || true
fi

mkdir -p var/lib/sessd/spool run/sessd
chown sessd:sessd var/lib/sessd run/sessd
chown root:sessd var/lib/sessd/spool
chmod 0700 var/lib/sessd
chmod 2770 var/lib/sessd/spool
chmod 0755 run/sessd

cat <<'EOF'

sessd has been installed, but it is not started automatically.

Start it now:
	/etc/rc.d/rc.sessd start

Enable it at boot by adding this line to /etc/rc.d/rc.local:
	/etc/rc.d/rc.sessd start

The native package is built with PAM and systemd disabled. See
/usr/doc/sessd-0.1.0/README.slackware for PAM and removal notes.

EOF
