#ifndef ZIRAN_CRYPTO_SHA512_H
#define ZIRAN_CRYPTO_SHA512_H

#include <stdint.h>
#include <string.h>

static inline uint64_t zx_sha512_rotate(uint64_t word, unsigned count) {
  return (word >> count) | (word << (64 - count));
}

/* SHA-512 and BLAKE2b share these initial values. */
static const uint64_t zx_sha512_initial[] = {
    UINT64_C(0x6a09e667f3bcc908), UINT64_C(0xbb67ae8584caa73b),
    UINT64_C(0x3c6ef372fe94f82b), UINT64_C(0xa54ff53a5f1d36f1),
    UINT64_C(0x510e527fade682d1), UINT64_C(0x9b05688c2b3e6c1f),
    UINT64_C(0x1f83d9abfb41bd6b), UINT64_C(0x5be0cd19137e2179)};

static const uint64_t zx_sha512_constants[] = {
    UINT64_C(0x428a2f98d728ae22), UINT64_C(0x7137449123ef65cd),
    UINT64_C(0xb5c0fbcfec4d3b2f), UINT64_C(0xe9b5dba58189dbbc),
    UINT64_C(0x3956c25bf348b538), UINT64_C(0x59f111f1b605d019),
    UINT64_C(0x923f82a4af194f9b), UINT64_C(0xab1c5ed5da6d8118),
    UINT64_C(0xd807aa98a3030242), UINT64_C(0x12835b0145706fbe),
    UINT64_C(0x243185be4ee4b28c), UINT64_C(0x550c7dc3d5ffb4e2),
    UINT64_C(0x72be5d74f27b896f), UINT64_C(0x80deb1fe3b1696b1),
    UINT64_C(0x9bdc06a725c71235), UINT64_C(0xc19bf174cf692694),
    UINT64_C(0xe49b69c19ef14ad2), UINT64_C(0xefbe4786384f25e3),
    UINT64_C(0x0fc19dc68b8cd5b5), UINT64_C(0x240ca1cc77ac9c65),
    UINT64_C(0x2de92c6f592b0275), UINT64_C(0x4a7484aa6ea6e483),
    UINT64_C(0x5cb0a9dcbd41fbd4), UINT64_C(0x76f988da831153b5),
    UINT64_C(0x983e5152ee66dfab), UINT64_C(0xa831c66d2db43210),
    UINT64_C(0xb00327c898fb213f), UINT64_C(0xbf597fc7beef0ee4),
    UINT64_C(0xc6e00bf33da88fc2), UINT64_C(0xd5a79147930aa725),
    UINT64_C(0x06ca6351e003826f), UINT64_C(0x142929670a0e6e70),
    UINT64_C(0x27b70a8546d22ffc), UINT64_C(0x2e1b21385c26c926),
    UINT64_C(0x4d2c6dfc5ac42aed), UINT64_C(0x53380d139d95b3df),
    UINT64_C(0x650a73548baf63de), UINT64_C(0x766a0abb3c77b2a8),
    UINT64_C(0x81c2c92e47edaee6), UINT64_C(0x92722c851482353b),
    UINT64_C(0xa2bfe8a14cf10364), UINT64_C(0xa81a664bbc423001),
    UINT64_C(0xc24b8b70d0f89791), UINT64_C(0xc76c51a30654be30),
    UINT64_C(0xd192e819d6ef5218), UINT64_C(0xd69906245565a910),
    UINT64_C(0xf40e35855771202a), UINT64_C(0x106aa07032bbd1b8),
    UINT64_C(0x19a4c116b8d2d0c8), UINT64_C(0x1e376c085141ab53),
    UINT64_C(0x2748774cdf8eeb99), UINT64_C(0x34b0bcb5e19b48a8),
    UINT64_C(0x391c0cb3c5c95a63), UINT64_C(0x4ed8aa4ae3418acb),
    UINT64_C(0x5b9cca4f7763e373), UINT64_C(0x682e6ff3d6b2b8a3),
    UINT64_C(0x748f82ee5defb2fc), UINT64_C(0x78a5636f43172f60),
    UINT64_C(0x84c87814a1f0ab72), UINT64_C(0x8cc702081a6439ec),
    UINT64_C(0x90befffa23631e28), UINT64_C(0xa4506cebde82bde9),
    UINT64_C(0xbef9a3f7b2c67915), UINT64_C(0xc67178f2e372532b),
    UINT64_C(0xca273eceea26619c), UINT64_C(0xd186b8c721c0c207),
    UINT64_C(0xeada7dd6cde0eb1e), UINT64_C(0xf57d4f7fee6ed178),
    UINT64_C(0x06f067aa72176fba), UINT64_C(0x0a637dc5a2c898a6),
    UINT64_C(0x113f9804bef90dae), UINT64_C(0x1b710b35131c471b),
    UINT64_C(0x28db77f523047d84), UINT64_C(0x32caab7b40c72493),
    UINT64_C(0x3c9ebe0a15c9bebc), UINT64_C(0x431d67c49c100d4c),
    UINT64_C(0x4cc5d4becb3e42b6), UINT64_C(0x597f299cfc657e2a),
    UINT64_C(0x5fcb6fab3ad6faec), UINT64_C(0x6c44198c4a475817),
};

static inline void zx_sha512_compress(uint64_t state[8], const uint8_t *block) {
  uint64_t words[80];
  for (unsigned i = 0; i < 16; i++) {
    uint64_t word = 0;
    for (unsigned j = 0; j < 8; j++) {
      word = (word << 8) | block[i * 8 + j];
    }
    words[i] = word;
  }
  for (unsigned i = 16; i < 80; i++) {
    uint64_t a = words[i - 15], b = words[i - 2];
    uint64_t s0 = zx_sha512_rotate(a, 1) ^ zx_sha512_rotate(a, 8) ^ (a >> 7);
    uint64_t s1 = zx_sha512_rotate(b, 19) ^ zx_sha512_rotate(b, 61) ^ (b >> 6);
    words[i] = s0 + s1 + words[i - 7] + words[i - 16];
  }
  uint64_t a = state[0], b = state[1], c = state[2], d = state[3];
  uint64_t e = state[4], f = state[5], g = state[6], h = state[7];
  for (unsigned i = 0; i < 80; i++) {
    uint64_t s1 =
        zx_sha512_rotate(e, 14) ^ zx_sha512_rotate(e, 18) ^ zx_sha512_rotate(e, 41);
    uint64_t first = h + s1 + ((e & f) ^ (~e & g)) + zx_sha512_constants[i] + words[i];
    uint64_t s0 =
        zx_sha512_rotate(a, 28) ^ zx_sha512_rotate(a, 34) ^ zx_sha512_rotate(a, 39);
    uint64_t second = s0 + ((a & b) ^ (a & c) ^ (b & c));
    h = g;
    g = f;
    f = e;
    e = d + first;
    d = c;
    c = b;
    b = a;
    a = first + second;
  }
  state[0] += a;
  state[1] += b;
  state[2] += c;
  state[3] += d;
  state[4] += e;
  state[5] += f;
  state[6] += g;
  state[7] += h;
  volatile uint64_t *wipe = words;
  for (unsigned i = 0; i < 80; i++) {
    wipe[i] = 0;
  }
}

/* One-shot SHA-512 over a contiguous byte string. The streaming host also
 * uses the block compressor above for SHA-384 and multipart SHA-512. */
static inline void zx_sha512_bytes(const uint8_t *input, size_t length,
                                   uint8_t out[64]) {
  uint64_t state[8];
  memcpy(state, zx_sha512_initial, sizeof state);
  size_t remaining = length;
  while (remaining >= 128) {
    zx_sha512_compress(state, input);
    input += 128;
    remaining -= 128;
  }
  uint8_t last[128] = {0};
  if (remaining) {
    memcpy(last, input, remaining);
  }
  last[remaining] = 0x80;
  if (remaining >= 112) {
    zx_sha512_compress(state, last);
    memset(last, 0, sizeof last);
  }
  uint64_t bytes = length;
  last[119] = (uint8_t)(bytes >> 61);
  for (unsigned i = 0; i < 8; i++) {
    last[127 - i] = (uint8_t)((bytes << 3) >> (i * 8));
  }
  zx_sha512_compress(state, last);
  for (unsigned i = 0; i < 64; i++) {
    out[i] = (uint8_t)(state[i / 8] >> (56 - 8 * (i % 8)));
  }
  volatile uint8_t *wipe = last;
  for (unsigned i = 0; i < 128; i++) {
    wipe[i] = 0;
  }
  volatile uint64_t *clear = state;
  for (unsigned i = 0; i < 8; i++) {
    clear[i] = 0;
  }
}

#endif
