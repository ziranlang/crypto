#include "blake2.h"
#include "ziran_crypto.h"
#include "digest32.h"
#include "sha512.h"
#include "zx/sha256.h"

#include <string.h>

/* A long run of blocks takes the processor's SHA instructions. */
static void sha256_blocks(uint32_t state[8], const uint8_t *data, size_t count) {
  ZxSha256 blocks = {0};
  memcpy(blocks.state, state, sizeof blocks.state);
  zx_sha256_update(&blocks, data, count * 64);
  memcpy(state, blocks.state, sizeof blocks.state);
  zx_crypto_clear(&blocks, sizeof blocks);
}

#if __STDC_HOSTED__
#define ZX_SHA256_BLOCKS sha256_blocks
#include "sha256_stream.h"
#else
/* Foreign callers in another ZX translation unit see an opaque context. */
#undef zx_crypto_sha256_init
#undef zx_crypto_sha256_update
#undef zx_crypto_sha256_final
void zx_crypto_sha256_init(void *context) {
  zx_sha256_stream_init(context);
}

int zx_crypto_sha256_update(void *context, const uint8_t *data, size_t size) {
  return zx_sha256_stream_update(context, data, size);
}

void zx_crypto_sha256_final(void *context, uint8_t *out) {
  zx_sha256_stream_final(context, out);
}
#endif

static void store64be(uint8_t *data, uint64_t value) {
  for (unsigned i = 0; i < 8; i++) {
    data[7 - i] = (uint8_t)(value >> (i * 8));
  }
}

typedef struct {
  union {
    uint32_t narrow[8];
    uint64_t wide[8];
  } state;

  uint8_t block[128];
  size_t used, block_size;
  uint64_t length, length_high;
  ZxCryptoHash hash;
} Sha;

static Sha sha_start(ZxCryptoHash hash) {
  static const uint64_t initial384[] = {0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL,
                                        0x9159015a3070dd17ULL, 0x152fecd8f70e5939ULL,
                                        0x67332667ffc00b31ULL, 0x8eb44a8768581511ULL,
                                        0xdb0c2e0d64f98fa7ULL, 0x47b5481dbefa4fa4ULL};
  Sha sha = {.hash = hash,
             .block_size =
                 (hash == ZX_CRYPTO_SHA512 || hash == ZX_CRYPTO_SHA384) ? 128 : 64};
  if (hash == ZX_CRYPTO_SHA384) {
    memcpy(sha.state.wide, initial384, sizeof initial384);
  } else if (hash == ZX_CRYPTO_SHA512) {
    memcpy(sha.state.wide, zx_sha512_initial, sizeof zx_sha512_initial);
  } else {
    zx_digest32_init(hash, sha.state.narrow);
  }
  return sha;
}

static void sha_compress(Sha *sha, const uint8_t *block) {
  if (sha->block_size == 128) {
    zx_sha512_compress(sha->state.wide, block);
  } else {
    zx_digest32_block(sha->hash, sha->state.narrow, block);
  }
}

static void sha_update(Sha *sha, ZxCryptoBytes input) {
  sha->length += input.size;
  sha->length_high += sha->length < input.size;
  while (input.size) {
    if (!sha->used && input.size >= sha->block_size) {
      /* Give the shared SHA-2 implementation a complete run of blocks. SHA-224
         uses the same compression with a different initial state and digest. */
      if ((sha->hash == ZX_CRYPTO_SHA256 || sha->hash == ZX_CRYPTO_SHA224) &&
          input.size >= 2 * sha->block_size) {
        size_t bytes = input.size - input.size % sha->block_size;
        sha256_blocks(sha->state.narrow, input.bytes, bytes / 64);
        input.bytes += bytes;
        input.size -= bytes;
        continue;
      }
      sha_compress(sha, input.bytes);
      input.bytes += sha->block_size;
      input.size -= sha->block_size;
      continue;
    }
    size_t space = sha->block_size - sha->used;
    size_t copy = input.size < space ? input.size : space;
    memcpy(sha->block + sha->used, input.bytes, copy);
    sha->used += copy;
    input.bytes += copy;
    input.size -= copy;
    if (sha->used == sha->block_size) {
      sha_compress(sha, sha->block);
      sha->used = 0;
    }
  }
}

size_t zx_crypto_digest_size(ZxCryptoHash hash) {
  static const size_t sizes[] = {20, 32, 64, 28, 48, 16};
  return sizes[hash];
}

static void sha_finish(Sha *sha, uint8_t *out) {
  if (sha->block_size == 128) {
    sha->block[sha->used++] = 0x80;
    if (sha->used > 112) {
      memset(sha->block + sha->used, 0, 128 - sha->used);
      sha_compress(sha, sha->block);
      sha->used = 0;
    }
    memset(sha->block + sha->used, 0, 112 - sha->used);
    uint64_t high = (sha->length_high << 3) | (sha->length >> 61);
    store64be(sha->block + 112, high);
    store64be(sha->block + 120, sha->length << 3);
    sha_compress(sha, sha->block);
    for (unsigned i = 0; i < zx_crypto_digest_size(sha->hash) / 8; i++) {
      store64be(out + i * 8, sha->state.wide[i]);
    }
  } else {
    zx_digest32_finish(sha->hash, sha->state.narrow, sha->block, sha->used,
                       sha->length);
    size_t count = zx_crypto_digest_size(sha->hash);
    for (size_t i = 0; i < count; i++) {
      out[i] = (uint8_t)(sha->state.narrow[i / 4] >>
                         (sha->hash == ZX_CRYPTO_MD5 ? 8 * (i % 4) : 24 - 8 * (i % 4)));
    }
  }
  zx_crypto_clear(sha, sizeof *sha);
}

void zx_crypto_digest(ZxCryptoHash hash, const ZxCryptoBytes *parts, size_t count,
                      uint8_t *out) {
  Sha sha = sha_start(hash);
  for (size_t i = 0; i < count; i++) {
    sha_update(&sha, parts[i]);
  }
  sha_finish(&sha, out);
}

void zx_crypto_hmac(ZxCryptoHash hash, ZxCryptoBytes key, const ZxCryptoBytes *parts,
                    size_t count, uint8_t *out) {
  uint8_t pad[128] = {0}, inner[64];
  Sha sha = sha_start(hash);
  size_t block_size = sha.block_size, output_size = zx_crypto_digest_size(hash);
  if (key.size > block_size) {
    zx_crypto_digest(hash, &key, 1, pad);
  } else if (key.size) {
    memcpy(pad, key.bytes, key.size);
  }
  for (size_t i = 0; i < block_size; i++) {
    pad[i] ^= 0x36;
  }
  sha_update(&sha, (ZxCryptoBytes){pad, block_size});
  for (size_t i = 0; i < count; i++) {
    sha_update(&sha, parts[i]);
  }
  sha_finish(&sha, inner);
  for (size_t i = 0; i < block_size; i++) {
    pad[i] ^= 0x36 ^ 0x5c;
  }
  ZxCryptoBytes outer[] = {{pad, block_size}, {inner, output_size}};
  zx_crypto_digest(hash, outer, 2, out);
  zx_crypto_clear(pad, sizeof pad);
  zx_crypto_clear(inner, sizeof inner);
}

void zx_crypto_hkdf_sha256(ZxCryptoBytes input, ZxCryptoBytes salt, ZxCryptoBytes info,
                           uint8_t *out, size_t length) {
  uint8_t extracted[32], digest[32], block = 1;
  zx_crypto_hmac(ZX_CRYPTO_SHA256, salt, &input, 1, extracted);
  ZxCryptoBytes parts[] = {{digest, 0}, info, {&block, 1}};
  while (length) {
    zx_crypto_hmac(ZX_CRYPTO_SHA256, (ZxCryptoBytes){extracted, sizeof extracted},
                   parts, 3, digest);
    size_t size = length < sizeof digest ? length : sizeof digest;
    memcpy(out, digest, size);
    out += size;
    length -= size;
    parts[0].size = sizeof digest;
    block++;
  }
  zx_crypto_clear(extracted, sizeof extracted);
  zx_crypto_clear(digest, sizeof digest);
}

void zx_crypto_blake2b(ZxCryptoBytes input, ZxCryptoBytes key, uint8_t *out,
                       size_t length) {
  if (!length || length > 64 || key.size > 64) {
    return;
  }
  uint8_t parameters[64] = {0};
  parameters[0] = (uint8_t)length;
  parameters[1] = (uint8_t)key.size;
  parameters[2] = parameters[3] = 1;
  ZxBlake2 state;
  zx_blake2_init(&state, 0, parameters, key.bytes, 0);
  zx_blake2_update(&state, input.bytes, input.size);
  zx_blake2_digest(&state, out);
  zx_crypto_clear(&state, sizeof state);
}

void zx_crypto_clear(void *buffer, size_t length) {
  volatile uint8_t *bytes = buffer;
  while (length--) {
    *bytes++ = 0;
  }
}
