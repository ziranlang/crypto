#ifndef ZIRAN_CRYPTO_BLAKE2_H
#define ZIRAN_CRYPTO_BLAKE2_H

#include "sha512.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* BLAKE2b and BLAKE2s share the schedule and streaming protocol. The small
 * variant masks every addition and rotation to its 32-bit lane width. */
typedef struct {
  uint64_t hash[8], low, high;
  uint8_t block[128];
  unsigned used, small, length, last_node;
} ZxBlake2;

static inline void zx_blake2_clear(void *buffer, size_t length) {
  volatile uint8_t *bytes = buffer;
  while (length--) {
    *bytes++ = 0;
  }
}

static inline uint64_t zx_blake2_load(const uint8_t *data, unsigned bytes) {
  uint64_t result = 0;
  for (unsigned i = 0; i < bytes; i++) {
    result |= (uint64_t)data[i] << (8 * i);
  }
  return result;
}

static inline uint64_t zx_blake2_rotate(uint64_t x, unsigned n, unsigned small) {
  unsigned bits = small ? 32 : 64;
  uint64_t mask = small ? UINT64_C(0xffffffff) : UINT64_MAX;
  return ((x >> n) | (x << (bits - n))) & mask;
}

static inline void zx_blake2_mix(uint64_t v[16], const uint8_t lane[4], uint64_t x,
                                 uint64_t y, unsigned small) {
  uint64_t *a = v + lane[0], *b = v + lane[1];
  uint64_t *c = v + lane[2], *d = v + lane[3];
  uint64_t mask = small ? UINT64_C(0xffffffff) : UINT64_MAX;
  *a = (*a + *b + x) & mask;
  *d = zx_blake2_rotate(*d ^ *a, small ? 16 : 32, small);
  *c = (*c + *d) & mask;
  *b = zx_blake2_rotate(*b ^ *c, small ? 12 : 24, small);
  *a = (*a + *b + y) & mask;
  *d = zx_blake2_rotate(*d ^ *a, small ? 8 : 16, small);
  *c = (*c + *d) & mask;
  *b = zx_blake2_rotate(*b ^ *c, small ? 7 : 63, small);
}

static inline void zx_blake2_compress(ZxBlake2 *s, unsigned last) {
  static const uint8_t order[10][16] = {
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
  static const uint8_t lanes[8][4] = {{0, 4, 8, 12},  {1, 5, 9, 13},  {2, 6, 10, 14},
                                      {3, 7, 11, 15}, {0, 5, 10, 15}, {1, 6, 11, 12},
                                      {2, 7, 8, 13},  {3, 4, 9, 14}};
  uint64_t v[16], words[16];
  unsigned bytes = s->small ? 4 : 8;
  uint64_t mask = s->small ? UINT64_C(0xffffffff) : UINT64_MAX;
  for (unsigned i = 0; i < 8; i++) {
    v[i] = s->hash[i];
    v[i + 8] = s->small ? zx_sha512_initial[i] >> 32 : zx_sha512_initial[i];
  }
  v[12] ^= s->small ? s->low & mask : s->low;
  v[13] ^= s->small ? s->low >> 32 : s->high;
  if (last) {
    v[14] ^= mask;
    if (s->last_node) {
      v[15] ^= mask;
    }
  }
  for (unsigned i = 0; i < 16; i++) {
    words[i] = zx_blake2_load(s->block + i * bytes, bytes);
  }
  unsigned rounds = s->small ? 10 : 12;
  for (unsigned round = 0; round < rounds; round++) {
    const uint8_t *indices = order[round % 10];
    for (unsigned i = 0; i < 8; i++) {
      zx_blake2_mix(v, lanes[i], words[indices[2 * i]], words[indices[2 * i + 1]],
                    s->small);
    }
  }
  for (unsigned i = 0; i < 8; i++) {
    s->hash[i] ^= v[i] ^ v[i + 8];
  }
  zx_blake2_clear(v, sizeof v);
  zx_blake2_clear(words, sizeof words);
}

static inline int zx_blake2_init(ZxBlake2 *s, unsigned small, const uint8_t *parameters,
                                 const uint8_t *key, unsigned last_node) {
  unsigned maximum = small ? 32 : 64, bytes = small ? 4 : 8;
  if (!parameters[0] || parameters[0] > maximum || parameters[1] > maximum) {
    return 0;
  }
  memset(s, 0, sizeof *s);
  s->small = small;
  s->length = parameters[0];
  s->last_node = last_node;
  for (unsigned i = 0; i < 8; i++) {
    uint64_t iv = small ? zx_sha512_initial[i] >> 32 : zx_sha512_initial[i];
    s->hash[i] = iv ^ zx_blake2_load(parameters + bytes * i, bytes);
  }
  if (parameters[1]) {
    memcpy(s->block, key, parameters[1]);
    s->used = small ? 64 : 128;
  }
  return 1;
}

static inline void zx_blake2_count(ZxBlake2 *s, unsigned amount) {
  uint64_t old = s->low;
  s->low += amount;
  if (s->low < old) {
    s->high++;
  }
}

static inline void zx_blake2_update(ZxBlake2 *s, const uint8_t *data, size_t length) {
  unsigned block = s->small ? 64 : 128;
  while (length) {
    if (s->used == block) {
      zx_blake2_count(s, block);
      zx_blake2_compress(s, 0);
      s->used = 0;
    }
    size_t n = block - s->used;
    if (n > length) {
      n = length;
    }
    memcpy(s->block + s->used, data, n);
    s->used += (unsigned)n;
    data += n;
    length -= n;
  }
}

static inline void zx_blake2_digest(const ZxBlake2 *state, uint8_t *out) {
  ZxBlake2 s = *state;
  unsigned block = s.small ? 64 : 128, bytes = s.small ? 4 : 8;
  zx_blake2_count(&s, s.used);
  memset(s.block + s.used, 0, block - s.used);
  zx_blake2_compress(&s, 1);
  for (unsigned i = 0; i < s.length; i++) {
    out[i] = (uint8_t)(s.hash[i / bytes] >> (8 * (i % bytes)));
  }
  zx_blake2_clear(&s, sizeof s);
}

#endif
