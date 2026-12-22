#ifndef ZIRAN_CRYPTO_DIGEST32_H
#define ZIRAN_CRYPTO_DIGEST32_H
#include "sha256.h"
#include "ziran_crypto.h" /* Its streaming part uses sha256.h. */
#include <string.h>

static inline void zx_digest_clear_words(volatile uint32_t *words, size_t count) {
  while (count) {
    words[--count] = 0;
  }
}

static inline uint32_t zx_digest_load32be(const uint8_t *data) {
  return ((uint32_t)data[0] << 24) | ((uint32_t)data[1] << 16) |
         ((uint32_t)data[2] << 8) | data[3];
}

/* RFC 1321. Used for compatibility with existing content digests. */
static inline void zx_md5_compress(uint32_t state[4], const uint8_t *block) {
  static const uint32_t add[64] = {
      0xd76aa478u, 0xe8c7b756u, 0x242070dbu, 0xc1bdceeeu, 0xf57c0fafu, 0x4787c62au,
      0xa8304613u, 0xfd469501u, 0x698098d8u, 0x8b44f7afu, 0xffff5bb1u, 0x895cd7beu,
      0x6b901122u, 0xfd987193u, 0xa679438eu, 0x49b40821u, 0xf61e2562u, 0xc040b340u,
      0x265e5a51u, 0xe9b6c7aau, 0xd62f105du, 0x2441453u,  0xd8a1e681u, 0xe7d3fbc8u,
      0x21e1cde6u, 0xc33707d6u, 0xf4d50d87u, 0x455a14edu, 0xa9e3e905u, 0xfcefa3f8u,
      0x676f02d9u, 0x8d2a4c8au, 0xfffa3942u, 0x8771f681u, 0x6d9d6122u, 0xfde5380cu,
      0xa4beea44u, 0x4bdecfa9u, 0xf6bb4b60u, 0xbebfbc70u, 0x289b7ec6u, 0xeaa127fau,
      0xd4ef3085u, 0x4881d05u,  0xd9d4d039u, 0xe6db99e5u, 0x1fa27cf8u, 0xc4ac5665u,
      0xf4292244u, 0x432aff97u, 0xab9423a7u, 0xfc93a039u, 0x655b59c3u, 0x8f0ccc92u,
      0xffeff47du, 0x85845dd1u, 0x6fa87e4fu, 0xfe2ce6e0u, 0xa3014314u, 0x4e0811a1u,
      0xf7537e82u, 0xbd3af235u, 0x2ad7d2bbu, 0xeb86d391u};
  static const unsigned shifts[] = {7, 12, 17, 22, 5, 9,  14, 20,
                                    4, 11, 16, 23, 6, 10, 15, 21};
  uint32_t w[16];
  for (unsigned i = 0; i < 16; i++) {
    const uint8_t *p = block + 4 * i;
    w[i] = p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24;
  }
  uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
  for (unsigned i = 0; i < 64; i++) {
    uint32_t f;
    unsigned j;
    if (i < 16) {
      f = (b & c) | (~b & d);
      j = i;
    } else if (i < 32) {
      f = (d & b) | (~d & c);
      j = (5 * i + 1) & 15;
    } else if (i < 48) {
      f = b ^ c ^ d;
      j = (3 * i + 5) & 15;
    } else {
      f = c ^ (b | ~d);
      j = (7 * i) & 15;
    }
    uint32_t t = a + f + add[i] + w[j];
    unsigned shift = shifts[(i >> 4) * 4 + (i & 3)];
    a = d;
    d = c;
    c = b;
    b += (t << shift) | (t >> (32 - shift));
  }
  state[0] += a;
  state[1] += b;
  state[2] += c;
  state[3] += d;
  zx_digest_clear_words(w, 16);
}

static inline void zx_sha1_compress(uint32_t state[5], const uint8_t *block) {
  uint32_t words[80];
  for (unsigned i = 0; i < 16; i++) {
    words[i] = zx_digest_load32be(block + i * 4);
  }
  for (unsigned i = 16; i < 80; i++) {
    uint32_t value = words[i - 3] ^ words[i - 8] ^ words[i - 14] ^ words[i - 16];
    words[i] = (value << 1) | (value >> 31);
  }
  uint32_t a = state[0], b = state[1], c = state[2], d = state[3], e = state[4];
  for (unsigned i = 0; i < 80; i++) {
    uint32_t f, round;
    if (i < 20) {
      f = (b & c) | (~b & d);
      round = 0x5a827999;
    } else if (i < 40) {
      f = b ^ c ^ d;
      round = 0x6ed9eba1;
    } else if (i < 60) {
      f = (b & c) | (b & d) | (c & d);
      round = 0x8f1bbcdc;
    } else {
      f = b ^ c ^ d;
      round = 0xca62c1d6;
    }
    uint32_t next = ((a << 5) | (a >> 27)) + f + e + round + words[i];
    e = d;
    d = c;
    c = (b << 30) | (b >> 2);
    b = a;
    a = next;
  }
  state[0] += a;
  state[1] += b;
  state[2] += c;
  state[3] += d;
  state[4] += e;
  zx_digest_clear_words(words, 80);
}

/* The 32-bit-word digests share a 64-byte block. Their native state words
 * are also useful to clients that do not require serialized digest bytes. */
static inline void zx_digest32_init(ZxCryptoHash kind, uint32_t *state) {
  static const uint32_t initial1[] = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476,
                                      0xc3d2e1f0};
  static const uint32_t initial224[] = {0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939,
                                        0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4};
  if (kind == ZX_CRYPTO_MD5 || kind == ZX_CRYPTO_SHA1) {
    memcpy(state, initial1, kind == ZX_CRYPTO_MD5 ? 16 : 20);
  } else {
    memcpy(state, kind == ZX_CRYPTO_SHA224 ? initial224 : zx_sha256_initial, 32);
  }
}

static inline void zx_digest32_block(ZxCryptoHash kind, uint32_t *state,
                                     const uint8_t *p) {
  if (kind == ZX_CRYPTO_MD5) {
    zx_md5_compress(state, p);
  } else if (kind == ZX_CRYPTO_SHA1) {
    zx_sha1_compress(state, p);
  } else {
    zx_sha256_compress(state, p);
  }
}

/* `tail` holds the unprocessed final length % 64 bytes. */
static inline void zx_digest32_finish(ZxCryptoHash kind, uint32_t *state, uint8_t *tail,
                                      size_t used, uint64_t length) {
  tail[used++] = 0x80;
  if (used > 56) {
    memset(tail + used, 0, 64 - used);
    zx_digest32_block(kind, state, tail);
    used = 0;
  }
  memset(tail + used, 0, 56 - used);
  uint64_t bits = length << 3;
  for (unsigned i = 0; i < 8; i++) {
    tail[kind == ZX_CRYPTO_MD5 ? 56 + i : 63 - i] = (uint8_t)(bits >> (8 * i));
  }
  zx_digest32_block(kind, state, tail);
}

static inline void zx_digest32_words(ZxCryptoHash kind, const uint8_t *data,
                                     size_t length, uint32_t *state) {
  zx_digest32_init(kind, state);
  size_t left = length;
  while (left >= 64) {
    zx_digest32_block(kind, state, data);
    data += 64;
    left -= 64;
  }
  uint8_t tail[64];
  if (left) {
    memcpy(tail, data, left);
  }
  zx_digest32_finish(kind, state, tail, left, length);
}
#endif
