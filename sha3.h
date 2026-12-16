#ifndef ZIRAN_CRYPTO_SHA3_H
#define ZIRAN_CRYPTO_SHA3_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* FIPS 202 Keccak-f[1600]. Byte access is explicitly little endian, so the
 * streaming state is independent of the host byte order and alignment. */
typedef struct {
  uint64_t lanes[25];
  unsigned rate, position;
} ZxSha3;

static inline uint64_t zx_sha3_rot(uint64_t x, unsigned n) {
  return n ? (x << n) | (x >> (64 - n)) : x;
}

static inline void zx_sha3_permute(uint64_t a[25]) {
  static const uint64_t rc[24] = {
      UINT64_C(0x0000000000000001), UINT64_C(0x0000000000008082),
      UINT64_C(0x800000000000808a), UINT64_C(0x8000000080008000),
      UINT64_C(0x000000000000808b), UINT64_C(0x0000000080000001),
      UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008009),
      UINT64_C(0x000000000000008a), UINT64_C(0x0000000000000088),
      UINT64_C(0x0000000080008009), UINT64_C(0x000000008000000a),
      UINT64_C(0x000000008000808b), UINT64_C(0x800000000000008b),
      UINT64_C(0x8000000000008089), UINT64_C(0x8000000000008003),
      UINT64_C(0x8000000000008002), UINT64_C(0x8000000000000080),
      UINT64_C(0x000000000000800a), UINT64_C(0x800000008000000a),
      UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008080),
      UINT64_C(0x0000000080000001), UINT64_C(0x8000000080008008)};
  static const unsigned rotation[25] = {0,  1, 62, 28, 27, 36, 44, 6,  55,
                                        20, 3, 10, 43, 25, 39, 41, 45, 15,
                                        21, 8, 18, 2,  61, 56, 14};
  for (unsigned round = 0; round < 24; round++) {
    uint64_t c[5], d[5], b[25];
    for (unsigned x = 0; x < 5; x++) {
      c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
    }
    for (unsigned x = 0; x < 5; x++) {
      d[x] = c[(x + 4) % 5] ^ zx_sha3_rot(c[(x + 1) % 5], 1);
    }
    for (unsigned y = 0; y < 5; y++) {
      for (unsigned x = 0; x < 5; x++) {
        unsigned i = x + 5 * y;
        b[y + 5 * ((2 * x + 3 * y) % 5)] = zx_sha3_rot(a[i] ^ d[x], rotation[i]);
      }
    }
    for (unsigned y = 0; y < 5; y++) {
      for (unsigned x = 0; x < 5; x++) {
        a[x + 5 * y] =
            b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
      }
    }
    a[0] ^= rc[round];
  }
}

static inline void zx_sha3_init(ZxSha3 *s, unsigned rate) {
  memset(s, 0, sizeof *s);
  s->rate = rate;
}

static inline void zx_sha3_xor(ZxSha3 *s, unsigned position, unsigned byte) {
  s->lanes[position / 8] ^= (uint64_t)byte << (8 * (position % 8));
}

static inline void zx_sha3_update(ZxSha3 *s, const uint8_t *data, size_t length) {
  for (size_t i = 0; i < length; i++) {
    zx_sha3_xor(s, s->position++, data[i]);
    if (s->position == s->rate) {
      zx_sha3_permute(s->lanes);
      s->position = 0;
    }
  }
}

/* Finalize a snapshot, preserving repeatable digests and subsequent updates.
 * SHA3 uses suffix 0x06; SHAKE uses 0x1f. */
static inline void zx_sha3_digest(const ZxSha3 *state, unsigned suffix, uint8_t *out,
                                  size_t length) {
  ZxSha3 s = *state;
  zx_sha3_xor(&s, s.position, suffix);
  zx_sha3_xor(&s, s.rate - 1, 0x80);
  zx_sha3_permute(s.lanes);
  s.position = 0;
  for (size_t i = 0; i < length; i++) {
    if (s.position == s.rate) {
      zx_sha3_permute(s.lanes);
      s.position = 0;
    }
    unsigned p = s.position++;
    out[i] = (uint8_t)(s.lanes[p / 8] >> (8 * (p % 8)));
  }
}

#endif
