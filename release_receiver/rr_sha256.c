/*
 * rr_sha256.c - compact, self-contained SHA-256 (FIPS 180-4).
 */
#include "release_receiver.h"

#include <string.h>

#define ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define CH(x, y, z) (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define BSIG0(x) (ROTR(x, 2) ^ ROTR(x, 13) ^ ROTR(x, 22))
#define BSIG1(x) (ROTR(x, 6) ^ ROTR(x, 11) ^ ROTR(x, 25))
#define SSIG0(x) (ROTR(x, 7) ^ ROTR(x, 18) ^ ((x) >> 3))
#define SSIG1(x) (ROTR(x, 17) ^ ROTR(x, 19) ^ ((x) >> 10))

static const uint32_t K[64] = {
	0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
	0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
	0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
	0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
	0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
	0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
	0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
	0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
	0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
	0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
	0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
	0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
	0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
	0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
	0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
	0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

void
rr_sha256_init(struct rr_sha256 *ctx)
{
	ctx->state[0] = 0x6a09e667U;
	ctx->state[1] = 0xbb67ae85U;
	ctx->state[2] = 0x3c6ef372U;
	ctx->state[3] = 0xa54ff53aU;
	ctx->state[4] = 0x510e527fU;
	ctx->state[5] = 0x9b05688cU;
	ctx->state[6] = 0x1f83d9abU;
	ctx->state[7] = 0x5be0cd19U;
	ctx->bitlen = 0;
	ctx->buflen = 0;
}

static void
sha256_transform(struct rr_sha256 *ctx, const uint8_t block[64])
{
	uint32_t w[64];
	uint32_t a, b, c, d, e, f, g, h, t1, t2;
	int i;

	for (i = 0; i < 16; i++)
		w[i] = ((uint32_t)block[i * 4] << 24) |
		    ((uint32_t)block[i * 4 + 1] << 16) |
		    ((uint32_t)block[i * 4 + 2] << 8) |
		    ((uint32_t)block[i * 4 + 3]);
	for (i = 16; i < 64; i++)
		w[i] = SSIG1(w[i - 2]) + w[i - 7] +
		    SSIG0(w[i - 15]) + w[i - 16];

	a = ctx->state[0];
	b = ctx->state[1];
	c = ctx->state[2];
	d = ctx->state[3];
	e = ctx->state[4];
	f = ctx->state[5];
	g = ctx->state[6];
	h = ctx->state[7];

	for (i = 0; i < 64; i++) {
		t1 = h + BSIG1(e) + CH(e, f, g) + K[i] + w[i];
		t2 = BSIG0(a) + MAJ(a, b, c);
		h = g;
		g = f;
		f = e;
		e = d + t1;
		d = c;
		c = b;
		b = a;
		a = t1 + t2;
	}

	ctx->state[0] += a;
	ctx->state[1] += b;
	ctx->state[2] += c;
	ctx->state[3] += d;
	ctx->state[4] += e;
	ctx->state[5] += f;
	ctx->state[6] += g;
	ctx->state[7] += h;
}

void
rr_sha256_update(struct rr_sha256 *ctx, const void *data, size_t len)
{
	const uint8_t *p = data;

	if (len == 0)
		return;
	ctx->bitlen += (uint64_t)len * 8;
	if (ctx->buflen) {
		size_t need = 64 - ctx->buflen;
		size_t take = len < need ? len : need;
		memcpy(ctx->buffer + ctx->buflen, p, take);
		ctx->buflen += take;
		p += take;
		len -= take;
		if (ctx->buflen == 64) {
			sha256_transform(ctx, ctx->buffer);
			ctx->buflen = 0;
		}
	}
	while (len >= 64) {
		sha256_transform(ctx, p);
		p += 64;
		len -= 64;
	}
	if (len) {
		memcpy(ctx->buffer, p, len);
		ctx->buflen = len;
	}
}

void
rr_sha256_final(struct rr_sha256 *ctx, uint8_t out[RR_DIGEST_SIZE])
{
	uint64_t bits = ctx->bitlen;
	size_t i;

	ctx->buffer[ctx->buflen++] = 0x80;
	if (ctx->buflen > 56) {
		while (ctx->buflen < 64)
			ctx->buffer[ctx->buflen++] = 0;
		sha256_transform(ctx, ctx->buffer);
		ctx->buflen = 0;
	}
	while (ctx->buflen < 56)
		ctx->buffer[ctx->buflen++] = 0;
	for (i = 0; i < 8; i++)
		ctx->buffer[56 + i] = (uint8_t)(bits >> (56 - i * 8));
	sha256_transform(ctx, ctx->buffer);
	for (i = 0; i < 8; i++) {
		out[i * 4] = (uint8_t)(ctx->state[i] >> 24);
		out[i * 4 + 1] = (uint8_t)(ctx->state[i] >> 16);
		out[i * 4 + 2] = (uint8_t)(ctx->state[i] >> 8);
		out[i * 4 + 3] = (uint8_t)ctx->state[i];
	}
	memset(ctx, 0, sizeof(*ctx));
}

void
rr_digest_to_hex(const uint8_t digest[RR_DIGEST_SIZE],
    char hex[RR_DIGEST_HEX_SIZE])
{
	static const char d[] = "0123456789abcdef";
	int i;

	if (digest == NULL) {
		hex[0] = '\0';
		return;
	}
	for (i = 0; i < RR_DIGEST_SIZE; i++) {
		hex[i * 2] = d[digest[i] >> 4];
		hex[i * 2 + 1] = d[digest[i] & 0xf];
	}
	hex[RR_DIGEST_SIZE * 2] = '\0';
}

int
rr_digest_from_hex(const char *hex, uint8_t digest[RR_DIGEST_SIZE])
{
	int i;

	if (hex == NULL)
		return RR_E_BAD_USAGE;
	for (i = 0; i < RR_DIGEST_SIZE; i++) {
		int hi, lo;
		char c;

		c = hex[i * 2];
		if (c >= '0' && c <= '9') hi = c - '0';
		else if (c >= 'a' && c <= 'f') hi = c - 'a' + 10;
		else if (c >= 'A' && c <= 'F') hi = c - 'A' + 10;
		else return RR_E_BAD_MANIFEST;
		c = hex[i * 2 + 1];
		if (c >= '0' && c <= '9') lo = c - '0';
		else if (c >= 'a' && c <= 'f') lo = c - 'a' + 10;
		else if (c >= 'A' && c <= 'F') lo = c - 'A' + 10;
		else return RR_E_BAD_MANIFEST;
		digest[i] = (uint8_t)((hi << 4) | lo);
	}
	if (hex[RR_DIGEST_SIZE * 2] != '\0')
		return RR_E_BAD_MANIFEST;
	return RR_OK;
}
