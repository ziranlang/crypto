#ifndef ZIRAN_CRYPTO_SHA256_STREAM_H
#define ZIRAN_CRYPTO_SHA256_STREAM_H
#include "ziran_crypto.h"
#include "sha256.h"
#include "digest32.h"
#include <string.h>

/* The one body of zx_crypto_sha256_init, update and final. C programs compiled
 * by Ziran get it inline. hashes.c exports it to native code by supplying
 * ZX_SHA256_BLOCKS(state, data, count); other native files link that. */
#if !__STDC_HOSTED__ || defined ZX_SHA256_BLOCKS

#ifdef ZX_SHA256_BLOCKS
#define ZX_SHA256_STREAM
#else
/* Keep the inline implementation private. A provider that includes this
 * header before hashes.c must still be able to export the public C ABI. */
#define zx_crypto_sha256_init zx_sha256_stream_init
#define zx_crypto_sha256_update zx_sha256_stream_update
#define zx_crypto_sha256_final zx_sha256_stream_final
#define ZX_SHA256_STREAM static inline
#define ZX_SHA256_BLOCKS zx_sha256_stream_blocks

static inline void zx_sha256_stream_blocks(uint32_t state[8], const uint8_t *data,
                                           size_t count) {
  for (; count; count--, data += 64) {
    zx_sha256_compress(state, data);
  }
}
#endif

/* Defined in digest32.h, which may be the file that includes this one. */
static inline void zx_digest32_finish(ZxCryptoHash, uint32_t *, uint8_t *, size_t,
                                      uint64_t);

ZX_SHA256_STREAM void zx_crypto_sha256_init(ZxCryptoSha256 *context) {
  memcpy(context->state, zx_sha256_initial, sizeof context->state);
  memset(context->block, 0, sizeof context->block);
  context->length = 0;
}

ZX_SHA256_STREAM int zx_crypto_sha256_update(ZxCryptoSha256 *context, const void *data,
                                             size_t size) {
  const uint8_t *bytes = data;
  if (size > UINT64_MAX / 8 - context->length) {
    return 0;
  }
  if (!size) {
    return 1;
  }
  size_t used = (size_t)(context->length % 64);
  context->length += size;
  if (used) {
    size_t fill = size < 64 - used ? size : 64 - used;
    memcpy(context->block + used, bytes, fill);
    if (used + fill < 64) {
      return 1;
    }
    ZX_SHA256_BLOCKS(context->state, context->block, 1);
    bytes += fill;
    size -= fill;
  }
  if (size >= 64) {
    ZX_SHA256_BLOCKS(context->state, bytes, size / 64);
    bytes += size - size % 64;
    size %= 64;
  }
  if (size) {
    memcpy(context->block, bytes, size);
  }
  return 1;
}

ZX_SHA256_STREAM void zx_crypto_sha256_final(ZxCryptoSha256 *context, uint8_t out[32]) {
  zx_digest32_finish(ZX_CRYPTO_SHA256, context->state, context->block,
                     (size_t)(context->length % 64), context->length);
  for (unsigned i = 0; i < 32; i++) {
    out[i] = (uint8_t)(context->state[i / 4] >> (24 - 8 * (i % 4)));
  }
  volatile uint8_t *secret = (volatile uint8_t *)context;
  for (size_t i = 0; i < sizeof *context; i++) {
    secret[i] = 0;
  }
}
#endif
#endif
