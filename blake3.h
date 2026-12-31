#ifndef ZIRAN_CRYPTO_BLAKE3_H
#define ZIRAN_CRYPTO_BLAKE3_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Unkeyed BLAKE3-256. Each set bit in chunks owns one completed subtree.
 * A stream of up to 2^64 - 1 bytes needs at most 54 left siblings. */
typedef struct {
  uint64_t chunks;
  uint32_t left[54][8], cv[8];
  uint8_t block[64];
  unsigned depth, blocks, used;
} ZxBlake3;

enum { ZX_B3_START = 1, ZX_B3_END = 2, ZX_B3_PARENT = 4, ZX_B3_ROOT = 8 };
static const uint32_t zx_b3_iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                     0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

static inline uint32_t zx_b3_rotr(uint32_t x, unsigned n) {
  return (x >> n) | (x << (32 - n));
}

/* Both column and diagonal passes use the BLAKE2s rotation distances.
 * Keep native 32-bit lanes so addition wraps without wide arithmetic. */
static inline void zx_b3_pass(uint32_t v[16], const uint32_t m[16], const uint8_t *p,
                              unsigned shift) {
  for (unsigned i = 0; i < 4; ++i) {
    uint32_t *b = v + 4 + ((i + shift) & 3);
    uint32_t *c = v + 8 + ((i + 2 * shift) & 3);
    uint32_t *d = v + 12 + ((i + 3 * shift) & 3);
    v[i] += *b + m[p[2 * i]];
    *d = zx_b3_rotr(*d ^ v[i], 16);
    *c += *d;
    *b = zx_b3_rotr(*b ^ *c, 12);
    v[i] += *b + m[p[2 * i + 1]];
    *d = zx_b3_rotr(*d ^ v[i], 8);
    *c += *d;
    *b = zx_b3_rotr(*b ^ *c, 7);
  }
}

static inline void zx_b3_compress(uint32_t cv[8], const uint32_t m[16], uint64_t index,
                                  unsigned length, unsigned flags) {
  static const uint8_t order[7][16] = {
      {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
      {2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8},
      {3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1},
      {10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6},
      {12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4},
      {9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7},
      {11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13}};
  uint32_t v[16];
  memcpy(v, cv, 32);
  memcpy(v + 8, zx_b3_iv, 16);
  v[12] = (uint32_t)index;
  v[13] = (uint32_t)(index >> 32);
  v[14] = length;
  v[15] = flags;
  for (unsigned r = 0; r < 7; ++r) {
    zx_b3_pass(v, m, order[r], 0);
    zx_b3_pass(v, m, order[r] + 8, 1);
  }
  for (unsigned i = 0; i < 8; ++i) {
    cv[i] = v[i] ^ v[i + 8];
  }
}

static inline void zx_blake3_init(ZxBlake3 *s) {
  s->chunks = 0;
  s->depth = s->blocks = s->used = 0;
  memcpy(s->cv, zx_b3_iv, sizeof s->cv);
}

static inline void zx_b3_block(ZxBlake3 *s, unsigned flags) {
  uint32_t m[16] = {0};
  for (unsigned i = 0; i < s->used; ++i) {
    m[i / 4] |= (uint32_t)s->block[i] << (8 * (i % 4));
  }
  zx_b3_compress(s->cv, m, s->chunks, s->used, flags | (s->blocks ? 0 : ZX_B3_START));
  s->used = 0;
  ++s->blocks;
}

static inline void zx_b3_merge(ZxBlake3 *s, unsigned flags) {
  uint32_t m[16];
  --s->depth;
  memcpy(m, s->left[s->depth], 32);
  memcpy(m + 8, s->cv, 32);
  memcpy(s->cv, zx_b3_iv, 32);
  zx_b3_compress(s->cv, m, 0, 64, flags | ZX_B3_PARENT);
}

/* Retain the last block until the next byte determines whether it is final.
 * Reject a stream length overflow before consuming any of the new bytes. */
static inline int zx_blake3_update(ZxBlake3 *s, const void *input, size_t length) {
  const uint8_t *p = input;
  uint64_t total = s->chunks * 1024 + s->blocks * 64 + s->used;
  if (length > UINT64_MAX - total || (!p && length)) {
    return 0;
  }
  while (length) {
    if (s->used == 64) {
      zx_b3_block(s, s->blocks == 15 ? ZX_B3_END : 0);
      if (s->blocks == 16) {
        ++s->chunks;
        for (uint64_t n = s->chunks; !(n & 1); n >>= 1) {
          zx_b3_merge(s, 0);
        }
        memcpy(s->left[s->depth], s->cv, 32);
        ++s->depth;
        memcpy(s->cv, zx_b3_iv, 32);
        s->blocks = 0;
      }
    }
    size_t take = 64 - s->used;
    if (take > length) {
      take = length;
    }
    memcpy(s->block + s->used, p, take);
    s->used += (unsigned)take;
    length -= take;
    p += take;
  }
  return 1;
}

/* Finish and reset for reuse, including the empty message. */
static inline void zx_blake3_final(ZxBlake3 *s, uint8_t out[32]) {
  zx_b3_block(s, ZX_B3_END | (s->depth ? 0 : ZX_B3_ROOT));
  while (s->depth) {
    zx_b3_merge(s, s->depth == 1 ? ZX_B3_ROOT : 0);
  }
  for (unsigned i = 0; i < 32; ++i) {
    out[i] = (uint8_t)(s->cv[i / 4] >> (8 * (i % 4)));
  }
  zx_blake3_init(s);
}

#endif
