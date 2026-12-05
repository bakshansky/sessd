/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include <errno.h>
#include <security/pam_appl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int
conversation(int count, const struct pam_message **messages, struct pam_response **responses,
             void *data)
{
	(void)count;
	(void)messages;
	(void)responses;
	(void)data;
	return PAM_CONV_ERR;
}

static int64_t
monotonic_us(void)
{
	struct timespec value;

	if (clock_gettime(CLOCK_MONOTONIC, &value) != 0) {
		return -1;
	}
	return (int64_t)value.tv_sec * INT64_C(1000000) + (int64_t)(value.tv_nsec / 1000);
}

static int
compare_i64(const void *left, const void *right)
{
	int64_t a = *(const int64_t *)left;
	int64_t b = *(const int64_t *)right;

	return a < b ? -1 : a > b ? 1 : 0;
}

static int64_t
percentile(const int64_t *sorted, size_t count, unsigned int percent)
{
	size_t rank = (count * percent + 99U) / 100U;

	if (rank == 0U) {
		rank = 1U;
	}
	return sorted[rank - 1U];
}

static void
print_series(const char *name, int64_t *values, size_t count)
{
	int64_t *sorted = malloc(count * sizeof(*sorted));

	if (sorted == NULL) {
		return;
	}
	memcpy(sorted, values, count * sizeof(*sorted));
	qsort(sorted, count, sizeof(*sorted), compare_i64);
	printf("%s_p50_us=%lld\n", name, (long long)percentile(sorted, count, 50U));
	printf("%s_p95_us=%lld\n", name, (long long)percentile(sorted, count, 95U));
	printf("%s_p99_us=%lld\n", name, (long long)percentile(sorted, count, 99U));
	printf("%s_max_us=%lld\n", name, (long long)sorted[count - 1U]);
	free(sorted);
}

int
main(int argc, char **argv)
{
	struct pam_conv conv = { .conv = conversation, .appdata_ptr = NULL };
	int64_t        *open_latency;
	int64_t        *close_latency;
	long            count;
	char           *end = NULL;
	int             failures = 0;

	if (argc != 4) {
		(void)fprintf(stderr, "usage: pam-latency SERVICE USER COUNT\n");
		return 2;
	}
	errno = 0;
	count = strtol(argv[3], &end, 10);
	if (errno != 0 || end == argv[3] || *end != '\0' || count <= 0 || count > 100000) {
		return 2;
	}
	open_latency = calloc((size_t)count, sizeof(*open_latency));
	close_latency = calloc((size_t)count, sizeof(*close_latency));
	if (open_latency == NULL || close_latency == NULL) {
		free(open_latency);
		free(close_latency);
		return 1;
	}

	for (long index = 0; index < count; ++index) {
		pam_handle_t *pamh = NULL;
		char          tty[32];
		int           rc;
		int64_t       started;

		(void)snprintf(tty, sizeof(tty), "lat%05ld", index);
		rc = pam_start(argv[1], argv[2], &conv, &pamh);
		if (rc != PAM_SUCCESS) {
			failures += 1;
			continue;
		}
		(void)pam_set_item(pamh, PAM_TTY, tty);
		started = monotonic_us();
		rc = pam_open_session(pamh, 0);
		open_latency[index] = monotonic_us() - started;
		if (rc != PAM_SUCCESS) {
			failures += 1;
		}
		started = monotonic_us();
		rc = pam_close_session(pamh, 0);
		close_latency[index] = monotonic_us() - started;
		if (rc != PAM_SUCCESS) {
			failures += 1;
		}
		(void)pam_end(pamh, PAM_SUCCESS);
	}

	printf("iterations=%ld\n", count);
	print_series("open", open_latency, (size_t)count);
	print_series("close", close_latency, (size_t)count);
	printf("failures=%d\n", failures);
	free(open_latency);
	free(close_latency);
	return failures == 0 ? 0 : 1;
}
