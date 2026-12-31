#include "../ziran_crypto.h"
#include <assert.h>
#include <stdio.h>

int main(void) {
  uint8_t a[32], b[32];
  for (unsigned i = 0; i < 32; ++i) {
    a[i] = b[i] = (uint8_t)(i * 37);
  }
  assert(zx_crypto_equal32(a, a) == 1);
  assert(zx_crypto_equal32(a, b) == 1);
  for (unsigned i = 0; i < 32; ++i) {
    for (unsigned bit = 0; bit < 8; ++bit) {
      b[i] = (uint8_t)(a[i] ^ (1u << bit));
      assert(zx_crypto_equal32(a, b) == 0);
      assert(zx_crypto_equal32(b, a) == 0);
    }
    b[i] = a[i];
  }
  b[0] ^= 128;
  b[31] ^= 128;
  assert(zx_crypto_equal32(a, b) == 0);
  puts("equal32 passed");
  return 0;
}
