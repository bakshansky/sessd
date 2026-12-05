/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

/* Compile src/main.c under a test-visible name: this test also defines its own
 * main(), and the linker will not accept two of them. */
#define main sessd_main
// NOLINTNEXTLINE(bugprone-suspicious-include): compile main.c under a test-visible name.
#include "../../src/main.c"
