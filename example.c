#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "chacha20.h"

void rand_fill_bytes(u8* buf, usize len) {
  for (usize i = 0; i < len; i++) {
    buf[i] = rand();
  }
}

void hexdump(const u8* bytes, usize len) {
  for (usize i = 0; i < len; i++) {
    printf("%02x ", bytes[i]);
  }
  putchar('\n');
}

int main() {
  u8 key[32];
  rand_fill_bytes(key, 32);

  u8 nonce[12];
  rand_fill_bytes(nonce, 12);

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
