/* Standalone freestanding FIPS 180-4 SHA-256 with Stage C register-resident ARM64 multi-block fast path. */
#include "b1_sha256.h"
#include <string.h>

#if defined(__aarch64__) || defined(__arm64__)
extern void b1_sha256_blocks_aligned_asm(uint32_t state[8], const uint8_t *blocks, size_t nblocks);
#endif

static uint32_t rotr32(uint32_t x, unsigned n) { return (x >> n) | (x << (32u - n)); }

static void sha256_transform(struct b1_sha256_ctx *ctx, const uint8_t block[64]) {
 static const uint32_t k[64] = {
  0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
  0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
  0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
  0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
  0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
  0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
  0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
  0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
 };
 uint32_t w[64];
 for (unsigned i = 0; i < 16u; i++) {
  w[i] = ((uint32_t)block[i * 4u] << 24) | ((uint32_t)block[i * 4u + 1u] << 16) |
         ((uint32_t)block[i * 4u + 2u] << 8) | (uint32_t)block[i * 4u + 3u];
 }
 for (unsigned i = 16u; i < 64u; i++) {
  uint32_t s0 = rotr32(w[i - 15u], 7u) ^ rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
  uint32_t s1 = rotr32(w[i - 2u], 17u) ^ rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);
  w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
 }
 uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
 uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
 for (unsigned i = 0; i < 64u; i++) {
  uint32_t s1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
  uint32_t ch = (e & f) ^ ((~e) & g);
  uint32_t t1 = h + s1 + ch + k[i] + w[i];
  uint32_t s0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
  uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
  uint32_t t2 = s0 + maj;
  h = g; g = f; f = e; e = d + t1;
  d = c; c = b; b = a; a = t1 + t2;
 }
 ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
 ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

void b1_sha256_init(struct b1_sha256_ctx *ctx) {
 ctx->state[0] = 0x6a09e667u; ctx->state[1] = 0xbb67ae85u;
 ctx->state[2] = 0x3c6ef372u; ctx->state[3] = 0xa54ff53au;
 ctx->state[4] = 0x510e527fu; ctx->state[5] = 0x9b05688cu;
 ctx->state[6] = 0x1f83d9abu; ctx->state[7] = 0x5be0cd19u;
 ctx->bitlen = 0;
 ctx->buflen = 0;
}

void b1_sha256_update(struct b1_sha256_ctx *ctx, const uint8_t *data, size_t len) {
 size_t i = 0;
 if (ctx->buflen > 0) {
  while (i < len && ctx->buflen < 64u) ctx->buf[ctx->buflen++] = data[i++];
  if (ctx->buflen == 64u) {
   sha256_transform(ctx, ctx->buf);
   ctx->bitlen += 512u;
   ctx->buflen = 0;
  }
 }
#if defined(__aarch64__) || defined(__arm64__)
 if (len - i >= 64u && (((uintptr_t)(data + i)) & 7u) == 0u) {
  size_t nblocks = (len - i) >> 6;
  b1_sha256_blocks_aligned_asm(ctx->state, data + i, nblocks);
  ctx->bitlen += (uint64_t)nblocks * 512u;
  i += nblocks << 6;
 }
#endif
 while (len - i >= 64u) {
  sha256_transform(ctx, data + i);
  ctx->bitlen += 512u;
  i += 64u;
 }
 while (i < len) ctx->buf[ctx->buflen++] = data[i++];
}

void b1_sha256_final(struct b1_sha256_ctx *ctx, uint8_t out[32]) {
 uint64_t total_bits = ctx->bitlen + ((uint64_t)ctx->buflen * 8u);
 ctx->buf[ctx->buflen++] = 0x80u;
 if (ctx->buflen > 56u) {
  memset(ctx->buf + ctx->buflen, 0, 64u - ctx->buflen);
  sha256_transform(ctx, ctx->buf);
  ctx->buflen = 0;
 }
 memset(ctx->buf + ctx->buflen, 0, 56u - ctx->buflen);
 for (unsigned i = 0; i < 8u; i++) {
  ctx->buf[56u + i] = (uint8_t)(total_bits >> (56u - i * 8u));
 }
 sha256_transform(ctx, ctx->buf);
 for (unsigned i = 0; i < 8u; i++) {
  out[i * 4u]      = (uint8_t)(ctx->state[i] >> 24);
  out[i * 4u + 1u] = (uint8_t)(ctx->state[i] >> 16);
  out[i * 4u + 2u] = (uint8_t)(ctx->state[i] >> 8);
  out[i * 4u + 3u] = (uint8_t)(ctx->state[i]);
 }
}

void b1_sha256_oneshot(const uint8_t *data, size_t len, uint8_t out[32]) {
 struct b1_sha256_ctx ctx;
 b1_sha256_init(&ctx);
 b1_sha256_update(&ctx, data, len);
 b1_sha256_final(&ctx, out);
}

#ifdef B1_HOST_TEST
/* Pure C byte-wise reference SHA-256 for differential host testing against the ARM64 ASM fast path. */
void b1_sha256_oneshot_ref(const uint8_t *data, size_t len, uint8_t out[32]) {
 struct b1_sha256_ctx ctx;
 b1_sha256_init(&ctx);
 size_t i = 0;
 while (len - i >= 64u) {
  sha256_transform(&ctx, data + i);
  ctx.bitlen += 512u;
  i += 64u;
 }
 while (i < len) ctx.buf[ctx.buflen++] = data[i++];
 b1_sha256_final(&ctx, out);
}
#endif
