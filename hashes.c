#include "ziran_crypto.h"
#include "zx/sha256.h"

#include <string.h>

static uint32_t load32be(const uint8_t *data) {
  return ((uint32_t)data[0] << 24) | ((uint32_t)data[1] << 16) |
         ((uint32_t)data[2] << 8) | data[3];
}

static uint64_t load64be(const uint8_t *data) {
  return ((uint64_t)load32be(data) << 32) | load32be(data + 4);
}

static void store64be(uint8_t *data, uint64_t value) {
  for (unsigned i = 0; i < 8; i++) {
    data[7 - i] = (uint8_t)(value >> (i * 8));
  }
}

static uint64_t rotr64(uint64_t bits, unsigned count) {
  return (bits >> count) | (bits << (64 - count));
}

/* RFC 1321. Used for compatibility with existing content digests. */
static void md5_compress(uint32_t state[4], const uint8_t *block) {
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
  zx_crypto_clear(w, sizeof w);
}

static void sha1_compress(uint32_t state[5], const uint8_t *block) {
  uint32_t words[80];
  for (unsigned i = 0; i < 16; i++) {
    words[i] = load32be(block + i * 4);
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
  zx_crypto_clear(words, sizeof words);
}

/* SHA-512 and BLAKE2b share these initial values. */
static const uint64_t initial512[] = {
    UINT64_C(0x6a09e667f3bcc908), UINT64_C(0xbb67ae8584caa73b),
    UINT64_C(0x3c6ef372fe94f82b), UINT64_C(0xa54ff53a5f1d36f1),
    UINT64_C(0x510e527fade682d1), UINT64_C(0x9b05688c2b3e6c1f),
    UINT64_C(0x1f83d9abfb41bd6b), UINT64_C(0x5be0cd19137e2179)};

static const uint64_t constants512[] = {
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

static void sha512_compress(uint64_t state[8], const uint8_t *block) {
  uint64_t words[80];
  for (unsigned i = 0; i < 16; i++) {
    words[i] = load64be(block + i * 8);
  }
  for (unsigned i = 16; i < 80; i++) {
    uint64_t a = words[i - 15], b = words[i - 2];
    uint64_t s0 = rotr64(a, 1) ^ rotr64(a, 8) ^ (a >> 7);
    uint64_t s1 = rotr64(b, 19) ^ rotr64(b, 61) ^ (b >> 6);
    words[i] = s0 + s1 + words[i - 7] + words[i - 16];
  }
  uint64_t a = state[0], b = state[1], c = state[2], d = state[3];
  uint64_t e = state[4], f = state[5], g = state[6], h = state[7];
  for (unsigned i = 0; i < 80; i++) {
    uint64_t s1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
    uint64_t first = h + s1 + ((e & f) ^ (~e & g)) + constants512[i] + words[i];
    uint64_t s0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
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
  zx_crypto_clear(words, sizeof words);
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
  static const uint32_t initial1[] = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476,
                                      0xc3d2e1f0};
  static const uint32_t initial256[] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
  static const uint32_t initial224[] = {0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939,
                                        0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4};
  static const uint64_t initial384[] = {0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL,
                                        0x9159015a3070dd17ULL, 0x152fecd8f70e5939ULL,
                                        0x67332667ffc00b31ULL, 0x8eb44a8768581511ULL,
                                        0xdb0c2e0d64f98fa7ULL, 0x47b5481dbefa4fa4ULL};
  Sha sha = {.hash = hash,
             .block_size =
                 (hash == ZX_CRYPTO_SHA512 || hash == ZX_CRYPTO_SHA384) ? 128 : 64};
  switch (hash) {
  case ZX_CRYPTO_SHA224:
    memcpy(sha.state.narrow, initial224, sizeof initial224);
    break;
  case ZX_CRYPTO_SHA384:
    memcpy(sha.state.wide, initial384, sizeof initial384);
    break;
  case ZX_CRYPTO_MD5:
  case ZX_CRYPTO_SHA1:
    memcpy(sha.state.narrow, initial1, sizeof initial1);
    break;
  case ZX_CRYPTO_SHA256:
    memcpy(sha.state.narrow, initial256, sizeof initial256);
    break;
  case ZX_CRYPTO_SHA512:
    memcpy(sha.state.wide, initial512, sizeof initial512);
    break;
  }
  return sha;
}

static void sha_compress(Sha *sha, const uint8_t *block) {
  switch (sha->hash) {
  case ZX_CRYPTO_MD5:
    md5_compress(sha->state.narrow, block);
    break;
  case ZX_CRYPTO_SHA1:
    sha1_compress(sha->state.narrow, block);
    break;
  case ZX_CRYPTO_SHA256:
  case ZX_CRYPTO_SHA224:
    zx_sha256_compress(sha->state.narrow, block);
    break;
  case ZX_CRYPTO_SHA512:
  case ZX_CRYPTO_SHA384:
    sha512_compress(sha->state.wide, block);
    break;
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
  size_t length_at = sha->block_size - (sha->block_size == 128 ? 16 : 8);
  sha->block[sha->used++] = 0x80;
  if (sha->used > length_at) {
    memset(sha->block + sha->used, 0, sha->block_size - sha->used);
    sha_compress(sha, sha->block);
    sha->used = 0;
  }
  memset(sha->block + sha->used, 0, length_at - sha->used);
  if (sha->block_size == 128) {
    uint64_t high = (sha->length_high << 3) | (sha->length >> 61);
    store64be(sha->block + length_at, high);
  }
  if (sha->hash == ZX_CRYPTO_MD5) {
    for (unsigned i = 0; i < 8; i++) {
      sha->block[56 + i] = (uint8_t)((sha->length << 3) >> (8 * i));
    }
  } else {
    store64be(sha->block + sha->block_size - 8, sha->length << 3);
  }
  sha_compress(sha, sha->block);
  if (sha->block_size == 128) {
    for (unsigned i = 0; i < zx_crypto_digest_size(sha->hash) / 8; i++) {
      store64be(out + i * 8, sha->state.wide[i]);
    }
  } else {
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
  *d = rotr64(*d ^ *a, 32);
  *c += *d;
  *b = rotr64(*b ^ *c, 24);
  *a += *b + y;
  *d = rotr64(*d ^ *a, 16);
  *c += *d;
  *b = rotr64(*b ^ *c, 63);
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
  memcpy(v + 8, initial512, sizeof initial512);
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
  memcpy(hash, initial512, sizeof hash);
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
