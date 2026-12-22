# Copyright 2026 Roman Bakshansky
# SPDX-License-Identifier: MIT OR Apache-2.0

EAPI=8

inherit acct-user

ACCT_USER_ID=-1
ACCT_USER_GROUPS=( sessd )
ACCT_USER_HOME=/var/lib/sessd
ACCT_USER_HOME_OWNER="sessd:sessd"
ACCT_USER_HOME_PERMS=0700
ACCT_USER_SHELL=/sbin/nologin
ACCT_USER_COMMENT="sessd session state daemon"

acct-user_add_deps
