#include "ziran_crypto.h"
#include "digest32.h"
#include "sha512.h"
#include "zx/sha256.h"

#include <string.h>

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
        ZxSha256 blocks = {0};
        memcpy(blocks.state, sha->state.narrow, sizeof blocks.state);
        zx_sha256_update(&blocks, input.bytes, bytes);
        memcpy(sha->state.narrow, blocks.state, sizeof blocks.state);
        zx_crypto_clear(&blocks, sizeof blocks);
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

static uint64_t load64le(const uint8_t *data) {
  uint64_t word = 0;
  for (unsigned i = 0; i < 8; i++) {
    word |= (uint64_t)data[i] << (8 * i);
  }
  return word;
}

static void blake_mix(uint64_t *v, const uint8_t *lane, uint64_t x, uint64_t y) {
  uint64_t *a = v + lane[0], *b = v + lane[1], *c = v + lane[2], *d = v + lane[3];
  *a += *b + x;
  *d = zx_sha512_rotate(*d ^ *a, 32);
  *c += *d;
  *b = zx_sha512_rotate(*b ^ *c, 24);
  *a += *b + y;
  *d = zx_sha512_rotate(*d ^ *a, 16);
  *c += *d;
  *b = zx_sha512_rotate(*b ^ *c, 63);
}

static void blake_compress(uint64_t hash[8], const uint8_t *data, uint64_t length,
                           uint64_t high, int last) {
  static const uint8_t order[][16] = {
      {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
      {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
      {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
      {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
      {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
      {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
      {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
      {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
      {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
      {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0}};
  static const uint8_t lanes[][4] = {{0, 4, 8, 12},  {1, 5, 9, 13},  {2, 6, 10, 14},
                                     {3, 7, 11, 15}, {0, 5, 10, 15}, {1, 6, 11, 12},
                                     {2, 7, 8, 13},  {3, 4, 9, 14}};
  uint64_t v[16], words[16];
  memcpy(v, hash, 8 * sizeof *v);
  memcpy(v + 8, zx_sha512_initial, sizeof zx_sha512_initial);
  v[12] ^= length;
  v[13] ^= high;
  if (last) {
    v[14] = ~v[14];
  }
  for (unsigned i = 0; i < 16; i++) {
    words[i] = load64le(data + i * 8);
  }
  for (unsigned round = 0; round < 12; round++) {
    const uint8_t *indices = order[round % 10];
    for (unsigned i = 0; i < 8; i++) {
      blake_mix(v, lanes[i], words[indices[2 * i]], words[indices[2 * i + 1]]);
    }
  }
  for (unsigned i = 0; i < 8; i++) {
    hash[i] ^= v[i] ^ v[i + 8];
  }
  zx_crypto_clear(v, sizeof v);
  zx_crypto_clear(words, sizeof words);
}

void zx_crypto_blake2b(ZxCryptoBytes input, ZxCryptoBytes key, uint8_t *out,
                       size_t length) {
  uint64_t hash[8], consumed = 0;
  uint8_t tail[128] = {0};
  memcpy(hash, zx_sha512_initial, sizeof hash);
  hash[0] ^= 0x01010000 | ((uint64_t)key.size << 8) | length;
  if (key.size) {
    memcpy(tail, key.bytes, key.size);
    consumed = sizeof tail;
    blake_compress(hash, tail, consumed, 0, !input.size);
  }
  while (input.size > sizeof tail) {
    consumed += sizeof tail;
    blake_compress(hash, input.bytes, consumed, 0, 0);
    input.bytes += sizeof tail;
    input.size -= sizeof tail;
  }
  if (!key.size || input.size) {
    memset(tail, 0, sizeof tail);
    if (input.size) {
      memcpy(tail, input.bytes, input.size);
    }
    uint64_t total = consumed + input.size;
    blake_compress(hash, tail, total, total < consumed, 1);
  }
  for (size_t i = 0; i < length; i++) {
    out[i] = (uint8_t)(hash[i / 8] >> (8 * (i % 8)));
  }
  zx_crypto_clear(hash, sizeof hash);
  zx_crypto_clear(tail, sizeof tail);
}

void zx_crypto_clear(void *buffer, size_t length) {
  volatile uint8_t *bytes = buffer;
  while (length--) {
    *bytes++ = 0;
  }
}
