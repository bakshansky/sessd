/* SPDX-FileCopyrightText: 2026 Roman Bakshansky */
/* SPDX-License-Identifier: MIT OR Apache-2.0 */

#include "sessd/util_uuid.h"

#include <errno.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>

#define SESSD_UUID_RANDOM_BYTES 10U
#define SESSD_UUID_BYTES 16U
#define SESSD_MILLISECONDS_PER_SECOND INT64_C(1000)
#define SESSD_UUID_COUNTER_MASK 0x0fffU

/* UUIDv7 has no monotonic guarantee when two calls share a millisecond. A
 * process-local counter in rand_a keeps generated IDs lexicographically
 * ordered. Timestamp and counter live in one 64-bit atomic so concurrent PAM
 * invocations (thread-per-session display managers) cannot race or duplicate
 * a value; the counter is 12 bits, so exhaustion advances the millisecond. */
static _Atomic uint64_t g_uuid_state = 0;

/**
 * read_random() - take UUID randomness from the kernel, not a PRNG.
 *
 * UUIDv7 needs unpredictable bits for the random tail; keeping no userspace
 * PRNG state avoids fork-safety and seeding problems in PAM and the daemon.
 */
static int
read_random(unsigned char *buffer, size_t length)
{
	size_t total = 0;

	while (total < length) {
		ssize_t count = getrandom(buffer + total, length - total, 0);

		if (count < 0) {
			if (errno == EINTR) {
				continue;
			}
			return -errno;
		}
		if (count == 0) {
			return -EIO;
		}
		total += (size_t)count;
	}
	return 0;
}

static void
format_uuid(const unsigned char bytes[SESSD_UUID_BYTES], char out[SESSD_UUID_STR_LEN])
{
	static const char hex[] = "0123456789abcdef";
	size_t            position = 0;

	for (size_t index = 0; index < SESSD_UUID_BYTES; ++index) {
		if (index == 4U || index == 6U || index == 8U || index == 10U) {
			out[position] = '-';
			position += 1U;
		}
		out[position] = hex[((unsigned int)bytes[index]) >> 4U];
		position += 1U;
		out[position] = hex[(unsigned int)bytes[index] & 0x0fU];
		position += 1U;
	}
	out[position] = '\0';
}

int
sessd_uuid_v7(char out[SESSD_UUID_STR_LEN])
{
	unsigned char   random_bytes[SESSD_UUID_RANDOM_BYTES] = { 0 };
	uint8_t         bytes[SESSD_UUID_BYTES];
	struct timespec timestamp;
	uint64_t        milliseconds;
	int             rc;

	if (out == NULL) {
		return -EINVAL;
	}

	if (clock_gettime(CLOCK_REALTIME, &timestamp) != 0) {
		return -errno;
	}
	if (timestamp.tv_sec < 0) {
		/* UUIDv7 stores an unsigned 48-bit Unix millisecond timestamp. A clock
		 * before the epoch would wrap into a far-future, unorderable id. */
		return -EINVAL;
	}
	rc = read_random(random_bytes, sizeof(random_bytes));
	if (rc != 0) {
		return rc;
	}

	milliseconds = (uint64_t)timestamp.tv_sec * (uint64_t)SESSD_MILLISECONDS_PER_SECOND +
	               (uint64_t)(timestamp.tv_nsec / 1000000L);

	uint64_t state = atomic_load_explicit(&g_uuid_state, memory_order_relaxed);
	for (;;) {
		uint64_t observed_ms = state >> 12U;
		uint64_t candidate;

		if (milliseconds > observed_ms) {
			candidate = milliseconds << 12U;
		} else if ((state & SESSD_UUID_COUNTER_MASK) != SESSD_UUID_COUNTER_MASK) {
			candidate = state + 1U;
		} else {
			/* 4096 ids in one millisecond: borrow the next millisecond. */
			candidate = (observed_ms + 1U) << 12U;
		}
		/* A weak CAS may fail spuriously; on failure it reloads state and the
		 * loop retries with the new value. The counter never goes backwards. */
		if (atomic_compare_exchange_weak_explicit(&g_uuid_state, &state, candidate,
		                                          memory_order_relaxed,
		                                          memory_order_relaxed)) {
			state = candidate;
			break;
		}
	}
	milliseconds = state >> 12U;
	uint16_t counter = (uint16_t)(state & SESSD_UUID_COUNTER_MASK);

	bytes[0] = (uint8_t)(milliseconds >> 40U);
	bytes[1] = (uint8_t)(milliseconds >> 32U);
	bytes[2] = (uint8_t)(milliseconds >> 24U);
	bytes[3] = (uint8_t)(milliseconds >> 16U);
	bytes[4] = (uint8_t)(milliseconds >> 8U);
	bytes[5] = (uint8_t)milliseconds;
	bytes[6] = (uint8_t)(0x70U | (((unsigned int)counter >> 8U) & 0x0fU));
	bytes[7] = (uint8_t)counter;
	bytes[8] = (uint8_t)(0x80U | ((unsigned int)random_bytes[2] & 0x3fU));
	bytes[9] = random_bytes[3];
	bytes[10] = random_bytes[4];
	bytes[11] = random_bytes[5];
	bytes[12] = random_bytes[6];
	bytes[13] = random_bytes[7];
	bytes[14] = random_bytes[8];
	bytes[15] = random_bytes[9];

	format_uuid(bytes, out);
	return 0;
}

/**
 * struct sha1_ctx - streaming SHA-1 state for UUIDv5.
 *
 * state is the five-word chaining value, total_bytes counts input, block is
 * the current 64-byte block, and used is the number of bytes in it. The struct
 * is stack-allocated per sessd_uuid_v5() call and never shared, so a v5 call
 * from two PAM threads cannot mix half-built digests.
 */
struct sha1_ctx {
	uint32_t      state[5];
	uint64_t      total_bytes;
	unsigned char block[64];
	size_t        used;
};

static uint32_t
rotate_left(uint32_t value, unsigned int bits)
{
	return (value << bits) | (value >> (32U - bits));
}

static void
sha1_transform(struct sha1_ctx *ctx, const unsigned char block[64])
{
	uint32_t words[80];
	uint32_t a;
	uint32_t b;
	uint32_t c;
	uint32_t d;
	uint32_t e;

	for (size_t index = 0; index < 16U; ++index) {
		words[index] = ((uint32_t)block[index * 4U] << 24U) |
		               ((uint32_t)block[index * 4U + 1U] << 16U) |
		               ((uint32_t)block[index * 4U + 2U] << 8U) |
		               (uint32_t)block[index * 4U + 3U];
	}
	for (size_t index = 16U; index < 80U; ++index) {
		words[index] = rotate_left(words[index - 3U] ^ words[index - 8U] ^
		                                   words[index - 14U] ^ words[index - 16U],
		                           1U);
	}
	a = ctx->state[0];
	b = ctx->state[1];
	c = ctx->state[2];
	d = ctx->state[3];
	e = ctx->state[4];
	for (size_t index = 0; index < 80U; ++index) {
		uint32_t f;
		uint32_t k;
		uint32_t temp;

		if (index < 20U) {
			f = (b & c) | ((~b) & d);
			k = 0x5a827999U;
		} else if (index < 40U) {
			f = b ^ c ^ d;
			k = 0x6ed9eba1U;
		} else if (index < 60U) {
			f = (b & c) | (b & d) | (c & d);
			k = 0x8f1bbcdcU;
		} else {
			f = b ^ c ^ d;
			k = 0xca62c1d6U;
		}
		temp = rotate_left(a, 5U) + f + e + k + words[index];
		e = d;
		d = c;
		c = rotate_left(b, 30U);
		b = a;
		a = temp;
	}
	ctx->state[0] += a;
	ctx->state[1] += b;
	ctx->state[2] += c;
	ctx->state[3] += d;
	ctx->state[4] += e;
}

static void
sha1_init(struct sha1_ctx *ctx)
{
	ctx->state[0] = 0x67452301U;
	ctx->state[1] = 0xefcdab89U;
	ctx->state[2] = 0x98badcfeU;
	ctx->state[3] = 0x10325476U;
	ctx->state[4] = 0xc3d2e1f0U;
	ctx->total_bytes = 0;
	ctx->used = 0;
}

static void
sha1_update(struct sha1_ctx *ctx, const unsigned char *data, size_t length)
{
	ctx->total_bytes += (uint64_t)length;
	while (length > 0U) {
		size_t available = sizeof(ctx->block) - ctx->used;
		size_t take = length < available ? length : available;

		for (size_t index = 0; index < take; ++index) {
			ctx->block[ctx->used + index] = data[index];
		}
		ctx->used += take;
		data += take;
		length -= take;
		if (ctx->used == sizeof(ctx->block)) {
			sha1_transform(ctx, ctx->block);
			ctx->used = 0;
		}
	}
}

static void
sha1_final(struct sha1_ctx *ctx, unsigned char digest[20])
{
	uint64_t bits = ctx->total_bytes * 8U;

	ctx->block[ctx->used] = 0x80U;
	ctx->used += 1U;
	if (ctx->used > 56U) {
		while (ctx->used < 64U) {
			ctx->block[ctx->used] = 0U;
			ctx->used += 1U;
		}
		sha1_transform(ctx, ctx->block);
		ctx->used = 0;
	}
	while (ctx->used < 56U) {
		ctx->block[ctx->used] = 0U;
		ctx->used += 1U;
	}
	for (size_t index = 0; index < 8U; ++index) {
		ctx->block[56U + index] = (unsigned char)(bits >> (56U - index * 8U));
	}
	sha1_transform(ctx, ctx->block);
	for (size_t index = 0; index < 5U; ++index) {
		digest[index * 4U] = (unsigned char)(ctx->state[index] >> 24U);
		digest[index * 4U + 1U] = (unsigned char)(ctx->state[index] >> 16U);
		digest[index * 4U + 2U] = (unsigned char)(ctx->state[index] >> 8U);
		digest[index * 4U + 3U] = (unsigned char)ctx->state[index];
	}
}

static int
hex_value(char character)
{
	if (character >= '0' && character <= '9') {
		return character - '0';
	}
	if (character >= 'a' && character <= 'f') {
		return character - 'a' + 10;
	}
	if (character >= 'A' && character <= 'F') {
		return character - 'A' + 10;
	}
	return -1;
}

static int
parse_uuid(const char *text, unsigned char out[SESSD_UUID_BYTES])
{
	size_t position = 0;

	if (text == NULL || strlen(text) != 36U) {
		return -EINVAL;
	}
	for (size_t index = 0; index < 36U;) {
		int high;
		int low;

		if (text[index] == '-') {
			index += 1U;
			continue;
		}
		if (position >= SESSD_UUID_BYTES) {
			return -EINVAL;
		}
		high = hex_value(text[index]);
		low = index + 1U < 36U ? hex_value(text[index + 1U]) : -1;
		if (high < 0 || low < 0) {
			return -EINVAL;
		}
		out[position] = (unsigned char)(((unsigned int)high << 4U) | (unsigned int)low);
		position += 1U;
		index += 2U;
	}
	return position == SESSD_UUID_BYTES ? 0 : -EINVAL;
}

int
sessd_uuid_v5(const char *name, char out[SESSD_UUID_STR_LEN])
{
	unsigned char   namespace_bytes[SESSD_UUID_BYTES];
	struct sha1_ctx ctx;
	unsigned char   digest[20];

	if (name == NULL || out == NULL) {
		return -EINVAL;
	}
	if (parse_uuid(SESSD_NAMESPACE_SESSD, namespace_bytes) != 0) {
		return -EINVAL;
	}
	sha1_init(&ctx);
	sha1_update(&ctx, namespace_bytes, sizeof(namespace_bytes));
	sha1_update(&ctx, (const unsigned char *)name, strlen(name));
	sha1_final(&ctx, digest);
	digest[6] = (unsigned char)((digest[6] & 0x0fU) | 0x50U);
	digest[8] = (unsigned char)((digest[8] & 0x3fU) | 0x80U);
	format_uuid(digest, out);
	return 0;
}
