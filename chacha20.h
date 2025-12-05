// https://datatracker.ietf.org/doc/html/rfc8439

#ifndef chaha20_h
#define chaha20_h

#include <stddef.h>
#include <stdint.h>

typedef uint8_t u8;
typedef uint32_t u32;
typedef size_t usize;

typedef struct {
  u32 key[8];    // 256-bit key (as 8 little-endian words)
  u32 nonce[3];  // 96-bit nonce
  u32 counter;   // 32-bit block counter
} ChaCha20Ctx;

void chacha20_init(ChaCha20Ctx* ctx, const u8 key[32], const u8 nonce[12], u32 counter);
void chacha20_block(ChaCha20Ctx* ctx, u8 keystream[64]);
void chacha20_apply(ChaCha20Ctx* ctx, u8* out, const u8* in, usize len);

#endif  // !chaha20_h
