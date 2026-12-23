#ifndef ZIRAN_CRYPTO_OPEN_FILE_H
#define ZIRAN_CRYPTO_OPEN_FILE_H

#include "ziran_crypto.h"

#define ZX_CRYPTO_FILE_LIMIT (64u * 1024 * 1024 + 16)

/* One sealed message in a file of its own, of at most ZX_CRYPTO_FILE_LIMIT bytes. */
typedef struct {
  const uint8_t *key;
  ZxCryptoBytes nonce, aad;
  const char *source;
} ZxCryptoSealedFile;

/* Decrypts the parts one after the other into TARGET. They go into a file beside it,
   which takes its place only when every part was unchanged and is written; otherwise
   nothing is left of it, and TARGET is as before. */
int zx_crypto_open_files(const ZxCryptoSealedFile *parts, size_t count,
                         const char *target);

#endif
