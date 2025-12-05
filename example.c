#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "chacha20.h"

void hexdump(const uint8_t* bytes, size_t len) {
  for (size_t i = 0; i < len; i++) {
    printf("%02x ", bytes[i]);
  }
  putchar('\n');
}

int main() {
  u8 key[32] = {
    // clang-format off
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
  };  // clang-format on

  u8 nonce[12] = {
    // clang-format off
    0x00, 0x01, 0x02, 0x03,
    0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b,
  };  // clang-format on

  u32 counter = 1;

  ChaCha20Ctx ctx;
  chacha20_init(&ctx, key, nonce, counter);

  const char* clear = "Hello, world!";
  u8 len = strlen(clear);

  printf("clear = ");
  hexdump((uint8_t*)clear, len);

  u8 enc[len];
  chacha20_apply(&ctx, enc, (u8*)clear, len);

  printf("enc   = ");
  hexdump(enc, len);

  chacha20_init(&ctx, key, nonce, counter);
  u8 dec[len];
  chacha20_apply(&ctx, dec, enc, len);

  printf("dec   = ");
  hexdump(dec, len);

  printf("%s\n", dec);

  return 0;
}
