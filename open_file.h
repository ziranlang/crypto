#ifndef ZIRAN_CRYPTO_OPEN_FILE_H
#define ZIRAN_CRYPTO_OPEN_FILE_H

#include "ziran_crypto.h"

#define ZX_CRYPTO_FILE_LIMIT (64u * 1024 * 1024 + 16)

/* Decrypts SOURCE, a sealed message of at most 64 MiB, into TARGET or onto its end.
   A message that was changed leaves TARGET as it is. */
int zx_crypto_open_file(const uint8_t key[32], ZxCryptoBytes nonce, ZxCryptoBytes aad,
                        const char *source, const char *target, int append);

#endif
