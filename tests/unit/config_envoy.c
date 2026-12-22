/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/*
 * Declarative SESSD_TEST_CONFIG(...) envoy markers for configuration #ifdefs.
 * This file is not an executable test: it exists solely to record that the
 * HAVE_SYSTEMD / HAVE_AUDIT / HAVE_SHADOW / SESSD_TEST_ALLOW_UNPRIVILEGED
 * branches are covered by the unit-suite configuration matrix, as required by
 * tools/dev/check-adr-refs.sh (rule config-no-envoy).
 */
/* SESSD_TEST_CONFIG(HAVE_SYSTEMD) */
/* SESSD_TEST_CONFIG(HAVE_AUDIT) */
/* SESSD_TEST_CONFIG(HAVE_SHADOW) */
/* SESSD_TEST_CONFIG(SESSD_TEST_ALLOW_UNPRIVILEGED) */
