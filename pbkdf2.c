#include "derive_job.h"
#include "ziran_crypto.h"
#include <string.h>

#ifdef __EMSCRIPTEN__
#include <emscripten.h>
#else
#define EMSCRIPTEN_KEEPALIVE static
#endif

EMSCRIPTEN_KEEPALIVE int zx_crypto_pbkdf2_compute(const uint8_t *password,
                                                  size_t password_size,
                                                  const uint8_t *salt, size_t salt_size,
                                                  const uint32_t *options,
                                                  uint8_t *output) {
  ZxCryptoBytes key = {password, password_size};
  uint32_t rounds = options[0];
  size_t remaining = options[1];
  for (uint8_t index = 1; remaining; index++) {
    uint8_t counter[4] = {0, 0, 0, index};
    ZxCryptoBytes input[] = {{salt, salt_size}, {counter, sizeof counter}};
    uint8_t block[32], previous[32];
    zx_crypto_hmac(ZX_CRYPTO_SHA256, key, input, 2, previous);
    memcpy(block, previous, sizeof block);
    ZxCryptoBytes digest = {previous, sizeof previous};
    for (uint32_t round = 1; round < rounds; round++) {
      zx_crypto_hmac(ZX_CRYPTO_SHA256, key, &digest, 1, previous);
      for (size_t i = 0; i < sizeof block; i++) {
        block[i] ^= previous[i];
      }
    }
    size_t count = remaining < sizeof block ? remaining : sizeof block;
    memcpy(output, block, count);
    output += count;
    remaining -= count;
    zx_crypto_clear(block, sizeof block);
    zx_crypto_clear(previous, sizeof previous);
  }
  return 1;
}

static int decode(ZxRuntime *r, const ZxValue *args, size_t count,
                  ZxDeriveParameters *parameters) {
  (void)r;
  if (count < 2 || !zx_derive_integer(args[0], 1, 1000000) ||
      !zx_derive_integer(args[1], 1, 64)) {
    return 0;
  }
  parameters->options[0] = (uint32_t)args[0].number;
  parameters->options[1] = (uint32_t)args[1].number;
  parameters->output_size = parameters->options[1];
  return 1;
}

static ZxValue create(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t count) {
  (void)self;
  (void)args;
  (void)count;
  static const ZxDeriveMethod method = {
      "_zx_crypto_pbkdf2_compute", 1024, 0, 4096, decode, zx_crypto_pbkdf2_compute};
  return zx_derive_methods(r, &method);
}

void zx_crypto_register_pbkdf2(ZxRuntime *r) {
  zx_register_native(r, "crypto.pbkdf2", create);
}
