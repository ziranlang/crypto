/* Link as a separate ZX unit against hashes.c, without the inline header. */
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

extern void zx_crypto_sha256_init(void *);
extern int zx_crypto_sha256_update(void *, const uint8_t *, size_t);
extern void zx_crypto_sha256_final(void *, uint8_t *);

int main(void) {
  uint64_t context[13];
  uint8_t out[32];
  static const uint8_t expected[32] = {
      0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde,
      0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
      0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};
  zx_crypto_sha256_init(context);
  assert(zx_crypto_sha256_update(context, (const uint8_t *)"a", 1));
  assert(zx_crypto_sha256_update(context, (const uint8_t *)"bc", 2));
  zx_crypto_sha256_final(context, out);
  assert(!memcmp(out, expected, 32));
  return 0;
}
