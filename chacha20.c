#include "chacha20.h"

#include <stdio.h>
#include <string.h>

static inline u32 rotl32(u32 n, u32 r) {
  return (n << r) | (n >> (32 - r));
}

static inline u32 load32_le(const u8* b) {
  return ((u32)b[0]) | ((u32)b[1] << 8) | ((u32)b[2] << 16) | ((u32)b[3] << 24);
}

static inline void store32_le(u8* b, u32 n) {
  b[0] = (u8)(n & 0xff);
  b[1] = (u8)((n >> 8) & 0xff);
  b[2] = (u8)((n >> 16) & 0xff);
  b[3] = (u8)((n >> 24) & 0xff);
}

static inline void chacha20_qr(u32* a, u32* b, u32* c, u32* d) {
  // clang-format off
  *a += *b; *d ^= *a; *d = rotl32(*d, 16);
  *c += *d; *b ^= *c; *b = rotl32(*b, 12);
  *a += *b; *d ^= *a; *d = rotl32(*d, 8);
  *c += *d; *b ^= *c; *b = rotl32(*b, 7);
  // clang-format on
}

void chacha20_init(ChaCha20Ctx* ctx, const u8 key[32], const u8 nonce[12], u32 counter) {
  for (int i = 0; i < 8; i++) {
    ctx->key[i] = load32_le(&key[i * 4]);
  }

  for (int i = 0; i < 3; i++) {
    ctx->nonce[i] = load32_le(&nonce[i * 4]);
  }

  ctx->counter = counter;
}

void chacha20_block(ChaCha20Ctx* ctx, u8 keystream[64]) {
  u32 x[16];
  u32 w[16];

  x[0] = 0x61707865;  // "expa"
  x[1] = 0x3320646e;  // "nd 3"
  x[2] = 0x79622d32;  // "2-by"
  x[3] = 0x6b206574;  // "te k"

  x[4] = ctx->key[0];
  x[5] = ctx->key[1];
  x[6] = ctx->key[2];
  x[7] = ctx->key[3];
  x[8] = ctx->key[4];
  x[9] = ctx->key[5];
  x[10] = ctx->key[6];
  x[11] = ctx->key[7];

  x[12] = ctx->counter;
  x[13] = ctx->nonce[0];
  x[14] = ctx->nonce[1];
  x[15] = ctx->nonce[2];

  memcpy(w, x, sizeof(w));

  for (int i = 0; i < 10; i++) {
    // Column round
    chacha20_qr(&w[0], &w[4], &w[8], &w[12]);
    chacha20_qr(&w[1], &w[5], &w[9], &w[13]);
    chacha20_qr(&w[2], &w[6], &w[10], &w[14]);
    chacha20_qr(&w[3], &w[7], &w[11], &w[15]);

    // Diagonal round
    chacha20_qr(&w[0], &w[5], &w[10], &w[15]);
    chacha20_qr(&w[1], &w[6], &w[11], &w[12]);
    chacha20_qr(&w[2], &w[7], &w[8], &w[13]);
    chacha20_qr(&w[3], &w[4], &w[9], &w[14]);
  }

  for (int i = 0; i < 16; i++) {
    store32_le(&keystream[i * 4], w[i] + x[i]);
  }
}

void chacha20_apply(ChaCha20Ctx* ctx, u8* out, const u8* in, usize len) {
  u8 keystream[64];

  while (len > 0) {
    chacha20_block(ctx, keystream);

    usize chunk = len < 64 ? len : 64;

    for (usize i = 0; i < chunk; i++) {
      out[i] = in[i] ^ keystream[i];
    }

    ctx->counter++;

    out += chunk;
    in += chunk;
    len -= chunk;
  }

  volatile u8* z = keystream;
  for (usize i = 0; i < 64; i++) z[i] = 0;
}
