#ifndef ZIRAN_CRYPTO_EVP_H
#define ZIRAN_CRYPTO_EVP_H
#include "ziran_crypto.h"

typedef struct evp_md_st {
  ZxCryptoHash hash;
} EVP_MD;
typedef struct engine_st ENGINE;

static inline const EVP_MD *EVP_sha256(void) {
  static const EVP_MD method = {ZX_CRYPTO_SHA256};
  return &method;
}

static inline int EVP_Digest(const void *data, size_t count, unsigned char *md,
                             unsigned int *size, const EVP_MD *type, ENGINE *impl) {
  if (!type || type->hash != ZX_CRYPTO_SHA256 || impl || !md || (!data && count))
    return 0;
  ZxCryptoSha256 context;
  zx_crypto_sha256_init(&context);
  if (!zx_crypto_sha256_update(&context, data, count)) return 0;
  zx_crypto_sha256_final(&context, md);
  if (size) *size = 32;
  return 1;
}
#endif
