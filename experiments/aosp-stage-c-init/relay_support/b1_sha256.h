#ifndef AOSP_B1_SHA256_H
#define AOSP_B1_SHA256_H
#include <stddef.h>
#include <stdint.h>

struct b1_sha256_ctx {
 uint32_t state[8];
 uint64_t bitlen;
 uint8_t buf[64];
 size_t buflen;
};

void b1_sha256_init(struct b1_sha256_ctx *ctx);
void b1_sha256_update(struct b1_sha256_ctx *ctx, const uint8_t *data, size_t len);
void b1_sha256_final(struct b1_sha256_ctx *ctx, uint8_t out[32]);
void b1_sha256_oneshot(const uint8_t *data, size_t len, uint8_t out[32]);
#endif
