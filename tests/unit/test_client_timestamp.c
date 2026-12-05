/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "harness.h"

#include <errno.h>
#include <stdint.h>

#include "client_common.h"

static int
test_timestamp_parse(void)
{
	int64_t value = 0;

	ASSERT_EQ_INT(sessd_client_parse_timestamp("@1700000000", &value), 0);
	ASSERT_TRUE(value == INT64_C(1700000000000000));
	ASSERT_EQ_INT(sessd_client_parse_timestamp("1700000000", &value), -EINVAL);
	ASSERT_EQ_INT(sessd_client_parse_timestamp("@0", &value), 0);
	ASSERT_TRUE(value == 0);
	ASSERT_EQ_INT(sessd_client_parse_timestamp("@-1", &value), 0);
	ASSERT_TRUE(value == -SESSD_USEC_PER_SECOND);
	ASSERT_EQ_INT(sessd_client_parse_timestamp("@9223372036854", &value), 0);
	ASSERT_TRUE(value == INT64_C(9223372036854000000));
	ASSERT_EQ_INT(sessd_client_parse_timestamp("@9223372036855", &value), -EINVAL);
	ASSERT_EQ_INT(sessd_client_parse_timestamp("@-9223372036854", &value), 0);
	ASSERT_TRUE(value == -INT64_C(9223372036854000000));
	ASSERT_EQ_INT(sessd_client_parse_timestamp("@-9223372036855", &value), -EINVAL);
	ASSERT_EQ_INT(sessd_client_parse_timestamp("@", &value), -EINVAL);
	ASSERT_EQ_INT(sessd_client_parse_timestamp("@1700000000x", &value), -EINVAL);
	ASSERT_EQ_INT(sessd_client_parse_timestamp("@9223372036854776", &value), -EINVAL);
	ASSERT_EQ_INT(sessd_client_parse_timestamp("@-9223372036854776", &value), -EINVAL);

	ASSERT_EQ_INT(sessd_client_parse_timestamp("2026-11-01", &value), 0);
	ASSERT_TRUE(value > 0);
	ASSERT_EQ_INT(sessd_client_parse_timestamp("1969-12-31", &value), 0);
	ASSERT_TRUE(value < 0);
	ASSERT_EQ_INT(sessd_client_parse_timestamp("2024-02-29", &value), 0);
	ASSERT_EQ_INT(sessd_client_parse_timestamp("1970-01-01T00:00:00", &value), 0);
	ASSERT_TRUE(value > -SESSD_USEC_PER_DAY && value < SESSD_USEC_PER_DAY);
	ASSERT_EQ_INT(sessd_client_parse_timestamp("2026-11-01T12:34:56", &value), 0);
	ASSERT_TRUE(value > 0);
	ASSERT_EQ_INT(sessd_client_parse_timestamp("1969-12-31T23:59:59", &value), 0);
	ASSERT_TRUE(value < 0);

	ASSERT_EQ_INT(sessd_client_parse_timestamp("2026-13-01", &value), -EINVAL);
	ASSERT_EQ_INT(sessd_client_parse_timestamp("2026-00-01", &value), -EINVAL);
	ASSERT_EQ_INT(sessd_client_parse_timestamp("2026-11-00", &value), -EINVAL);
	ASSERT_EQ_INT(sessd_client_parse_timestamp("2026-11-32", &value), -EINVAL);
	ASSERT_EQ_INT(sessd_client_parse_timestamp("2026-02-29", &value), -EINVAL);
	ASSERT_EQ_INT(sessd_client_parse_timestamp("2026-04-31", &value), -EINVAL);
	ASSERT_EQ_INT(sessd_client_parse_timestamp("2026-11-01T99:00:00", &value), -EINVAL);
	ASSERT_EQ_INT(sessd_client_parse_timestamp("2026-11-01T24:00:00", &value), -EINVAL);
	ASSERT_EQ_INT(sessd_client_parse_timestamp("2026-11-01T12:60:00", &value), -EINVAL);
	ASSERT_EQ_INT(sessd_client_parse_timestamp("2026-11-01T12:34:60", &value), -EINVAL);
	ASSERT_EQ_INT(sessd_client_parse_timestamp("2026/11/01", &value), -EINVAL);
	ASSERT_EQ_INT(sessd_client_parse_timestamp("2026-11/01", &value), -EINVAL);
	ASSERT_EQ_INT(sessd_client_parse_timestamp("2026-11-01 12:34:56", &value), -EINVAL);
	ASSERT_EQ_INT(sessd_client_parse_timestamp("2026-11-01T12-34-56", &value), -EINVAL);
	ASSERT_EQ_INT(sessd_client_parse_timestamp("2026-11-01T12:34-56", &value), -EINVAL);
	ASSERT_EQ_INT(sessd_client_parse_timestamp("2026-11-01T12-34:56", &value), -EINVAL);
	ASSERT_EQ_INT(sessd_client_parse_timestamp("not-a-time", &value), -EINVAL);
	ASSERT_EQ_INT(sessd_client_parse_timestamp("2026-1-1", &value), -EINVAL);
	ASSERT_EQ_INT(sessd_client_parse_timestamp("", &value), -EINVAL);
	ASSERT_EQ_INT(sessd_client_parse_timestamp(NULL, &value), -EINVAL);
	ASSERT_EQ_INT(sessd_client_parse_timestamp("2026-11-01", NULL), -EINVAL);

	value = INT64_C(424242);
	ASSERT_EQ_INT(sessd_client_parse_timestamp("2026-13-01", &value), -EINVAL);
	ASSERT_TRUE(value == INT64_C(424242));
	return 0;
}

static const struct sessd_test_case cases[] = {
	RUN_TEST(test_timestamp_parse),
};

TEST_MAIN(cases)
