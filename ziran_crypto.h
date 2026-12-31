#ifndef ZIRAN_CRYPTO_H
#define ZIRAN_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

/* Compare 32-byte tags without a content-dependent exit. Volatile accesses
 * keep every byte read and every reduction step observable to the compiler. */
static inline int zx_crypto_equal32(const uint8_t a[32], const uint8_t b[32]) {
  const volatile uint8_t *left = a;
  const volatile uint8_t *right = b;
  volatile unsigned difference = 0;
  for (unsigned i = 0; i < 32; ++i) {
    difference |= (unsigned)(left[i] ^ right[i]);
  }
  return difference == 0;
}

typedef struct {
  const uint8_t *bytes;
  size_t size;
} ZxCryptoBytes;

typedef enum {
  ZX_CRYPTO_SHA1,
  ZX_CRYPTO_SHA256,
  ZX_CRYPTO_SHA512,
  ZX_CRYPTO_SHA224,
  ZX_CRYPTO_SHA384,
  ZX_CRYPTO_MD5
} ZxCryptoHash;

/* SHA-256 of input that arrives in pieces of any size. The caller owns the
 * context; nothing is allocated. */
typedef struct {
  uint32_t state[8];
  uint8_t block[64];
  uint64_t length;
} ZxCryptoSha256;

/* Update returns 0 and changes nothing once the input exceeds 2^61 - 1 bytes.
 * Final writes the digest and clears the context, which then needs init again.
 * Clear a context that is given up earlier with zx_crypto_clear. */
#if __STDC_HOSTED__
void zx_crypto_sha256_init(ZxCryptoSha256 *);
int zx_crypto_sha256_update(ZxCryptoSha256 *, const void *data, size_t size);
void zx_crypto_sha256_final(ZxCryptoSha256 *, uint8_t out[32]);
#else
#include "sha256_stream.h"
#endif

size_t zx_crypto_digest_size(ZxCryptoHash);
void zx_crypto_digest(ZxCryptoHash, const ZxCryptoBytes *, size_t count, uint8_t *out);
void zx_crypto_hmac(ZxCryptoHash, ZxCryptoBytes key, const ZxCryptoBytes *,
                    size_t count, uint8_t *out);
void zx_crypto_hkdf_sha256(ZxCryptoBytes input, ZxCryptoBytes salt, ZxCryptoBytes info,
                           uint8_t *out, size_t length);
void zx_crypto_blake2b(ZxCryptoBytes input, ZxCryptoBytes key, uint8_t *out,
                       size_t length);
void zx_crypto_chacha20_block(const uint8_t key[32], const uint8_t nonce[12],
                              uint32_t counter, uint8_t out[64]);
int zx_crypto_chacha20(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter,
                       ZxCryptoBytes input, uint8_t *out);
void zx_crypto_hchacha20(const uint8_t key[32], const uint8_t nonce[16],
                         uint8_t out[32]);
void zx_crypto_poly1305(const uint8_t key[32], ZxCryptoBytes input, uint8_t out[16]);
/* Nonce is 12 (IETF) or 24 (XChaCha) bytes. Output includes the 16-byte tag. */
int zx_crypto_seal(const uint8_t key[32], ZxCryptoBytes nonce, ZxCryptoBytes plain,
                   ZxCryptoBytes aad, uint8_t *out);
int zx_crypto_open(const uint8_t key[32], ZxCryptoBytes nonce, ZxCryptoBytes sealed,
                   ZxCryptoBytes aad, uint8_t *out);
void zx_crypto_clear(void *buffer, size_t length);
void zx_crypto_aes256_decrypt_block(const uint8_t key[32], const uint8_t in[16],
                                    uint8_t out[16]);
size_t zx_crypto_openssl_decrypt(const uint8_t *text, size_t length,
                                 ZxCryptoBytes passphrase, uint32_t rounds,
                                 uint8_t *out);

#endif
