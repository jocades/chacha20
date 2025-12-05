#include <stdio.h>
#include <string.h>

#include "chacha20.h"

// Block functions [https://datatracker.ietf.org/doc/html/rfc8439#appendix-A.1]

void test_block_1() {
  u8 key[32] = {0};
  u8 nonce[12] = {0};
  u32 counter = 0;

  ChaCha20Ctx ctx;
  chacha20_init(&ctx, key, nonce, counter);

  u8 keystream[64];
  chacha20_block(&ctx, keystream);

  fwrite(keystream, 1, 64, stdout);
}

void test_block_2() {
  u8 key[32] = {0};
  u8 nonce[12] = {0};
  u32 counter = 1;

  ChaCha20Ctx ctx;
  chacha20_init(&ctx, key, nonce, counter);

  u8 keystream[64];
  chacha20_block(&ctx, keystream);

  fwrite(keystream, 1, 64, stdout);
}

void test_block_3() {
  u8 key[32] = {0};
  key[31] = 1;

  u8 nonce[12] = {0};
  u32 counter = 1;

  ChaCha20Ctx ctx;
  chacha20_init(&ctx, key, nonce, counter);

  u8 keystream[64];
  chacha20_block(&ctx, keystream);

  fwrite(keystream, 1, 64, stdout);
}

// Encryption [https://datatracker.ietf.org/doc/html/rfc8439#appendix-A.2]

void test_enc_2() {
  u8 key[32] = {0};
  key[31] = 1;

  u8 nonce[12] = {0};
  nonce[11] = 2;

  u32 counter = 1;

  const char* clear =
    "Any submission to the IETF intended by the Contributor for publication as all or part of an "
    "IETF Internet-Draft or RFC and any statement made within the context of an IETF activity is "
    "considered an \"IETF Contribution\". Such statements include oral statements in IETF "
    "sessions, as well as written and electronic communications made at any time or place, "
    "which are addressed to";

  ChaCha20Ctx ctx;
  chacha20_init(&ctx, key, nonce, counter);

  usize len = strlen(clear);
  u8 out[len];

  chacha20_apply(&ctx, out, (u8*)clear, len);
  fwrite(out, 1, len, stdout);
}

int main() {
  test_enc_2();
}
