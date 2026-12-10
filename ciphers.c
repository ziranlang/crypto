#include "ziran_crypto.h"

#include <string.h>

static uint32_t load32le(const uint8_t *data) {
  return (uint32_t)data[0] | ((uint32_t)data[1] << 8) | ((uint32_t)data[2] << 16) |
         ((uint32_t)data[3] << 24);
}

static void store32le(uint8_t *data, uint32_t word) {
  for (unsigned i = 0; i < 4; i++) {
    data[i] = (uint8_t)(word >> (8 * i));
  }
}

static void store64le(uint8_t *data, uint64_t word) {
  for (unsigned i = 0; i < 8; i++) {
    data[i] = (uint8_t)(word >> (8 * i));
  }
}

static uint32_t rotl32(uint32_t word, unsigned shift) {
  return (word << shift) | (word >> (32 - shift));
}

static void quarter(uint32_t *state, unsigned i, unsigned j, unsigned k, unsigned l) {
  uint32_t a = state[i], b = state[j], c = state[k], d = state[l];
  a += b;
  d = rotl32(d ^ a, 16);
  c += d;
  b = rotl32(b ^ c, 12);
  a += b;
  d = rotl32(d ^ a, 8);
  c += d;
  b = rotl32(b ^ c, 7);
  state[i] = a;
  state[j] = b;
  state[k] = c;
  state[l] = d;
}

static void chacha_key(uint32_t *state, const uint8_t key[32]) {
  static const uint32_t constants[] = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};
  memcpy(state, constants, sizeof constants);
  for (unsigned i = 0; i < 8; i++) {
    state[4 + i] = load32le(key + 4 * i);
  }
}

static void chacha_rounds(uint32_t *state) {
  for (unsigned round = 0; round < 10; round++) {
    quarter(state, 0, 4, 8, 12);
    quarter(state, 1, 5, 9, 13);
    quarter(state, 2, 6, 10, 14);
    quarter(state, 3, 7, 11, 15);
    quarter(state, 0, 5, 10, 15);
    quarter(state, 1, 6, 11, 12);
    quarter(state, 2, 7, 8, 13);
    quarter(state, 3, 4, 9, 14);
  }
}

void zx_crypto_chacha20_block(const uint8_t key[32], const uint8_t nonce[12],
                              uint32_t counter, uint8_t out[64]) {
  uint32_t initial[16], state[16];
  chacha_key(initial, key);
  initial[12] = counter;
  for (unsigned i = 0; i < 3; i++) {
    initial[13 + i] = load32le(nonce + 4 * i);
  }
  memcpy(state, initial, sizeof state);
  chacha_rounds(state);
  for (unsigned i = 0; i < 16; i++) {
    store32le(out + 4 * i, state[i] + initial[i]);
  }
  zx_crypto_clear(initial, sizeof initial);
  zx_crypto_clear(state, sizeof state);
}

static int counter_fits(uint32_t counter, size_t length) {
  uint64_t blocks = (uint64_t)length / 64 + (length % 64 != 0);
  return blocks <= UINT64_C(0x100000000) - counter;
}

int zx_crypto_chacha20(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter,
                       ZxCryptoBytes input, uint8_t *out) {
  if (!counter_fits(counter, input.size)) {
    return 0;
  }
  uint8_t block[64];
  while (input.size) {
    size_t length = input.size < sizeof block ? input.size : sizeof block;
    zx_crypto_chacha20_block(key, nonce, counter++, block);
    for (size_t i = 0; i < length; i++) {
      out[i] = input.bytes[i] ^ block[i];
    }
    out += length;
    input.bytes += length;
    input.size -= length;
  }
  zx_crypto_clear(block, sizeof block);
  return 1;
}

void zx_crypto_hchacha20(const uint8_t key[32], const uint8_t nonce[16],
                         uint8_t out[32]) {
  uint32_t state[16];
  chacha_key(state, key);
  for (unsigned i = 0; i < 4; i++) {
    state[12 + i] = load32le(nonce + 4 * i);
  }
  chacha_rounds(state);
  for (unsigned i = 0; i < 4; i++) {
    store32le(out + 4 * i, state[i]);
    store32le(out + 16 + 4 * i, state[12 + i]);
  }
  zx_crypto_clear(state, sizeof state);
}

typedef struct {
  uint64_t h[10], r[10];
} Poly1305;

static void poly_limbs(const uint8_t *data, size_t length, uint64_t result[10]) {
  uint32_t buffer = 0;
  unsigned bits = 0;
  size_t at = 0;
  for (unsigned i = 0; i < 10; i++) {
    while (bits < 13) {
      if (at < length) {
        buffer |= (uint32_t)data[at] << bits;
      }
      at++;
      bits += 8;
    }
    result[i] = buffer & 8191;
    buffer >>= 13;
    bits -= 13;
  }
}

static Poly1305 poly_start(const uint8_t key[32]) {
  uint8_t clamped[16];
  memcpy(clamped, key, sizeof clamped);
  for (unsigned i = 3; i < 16; i += 4) {
    clamped[i] &= 15;
  }
  for (unsigned i = 4; i < 16; i += 4) {
    clamped[i] &= 252;
  }
  Poly1305 poly = {0};
  poly_limbs(clamped, sizeof clamped, poly.r);
  zx_crypto_clear(clamped, sizeof clamped);
  return poly;
}

/* Limbs are base 2^13. Multiples of 2^130 reduce to 5 modulo 2^130 - 5. */
static void poly_block(Poly1305 *poly, const uint8_t *data, size_t length) {
  uint8_t block[17] = {0};
  memcpy(block, data, length);
  block[length] = 1;
  uint64_t input[10], product[10] = {0};
  poly_limbs(block, length + 1, input);
  for (unsigned i = 0; i < 10; i++) {
    poly->h[i] += input[i];
    for (unsigned j = 0; j < 10; j++) {
      unsigned position = i + j;
      uint64_t value = poly->h[i] * poly->r[j];
      if (position < 10) {
        product[position] += value;
      } else {
        product[position - 10] += value * 5;
      }
    }
  }
  for (unsigned pass = 0; pass < 3; pass++) {
    uint64_t carry = 0;
    for (unsigned i = 0; i < 10; i++) {
      uint64_t value = product[i] + carry;
      product[i] = value & 8191;
      carry = value >> 13;
    }
    product[0] += carry * 5;
  }
  memcpy(poly->h, product, sizeof poly->h);
  zx_crypto_clear(block, sizeof block);
  zx_crypto_clear(input, sizeof input);
  zx_crypto_clear(product, sizeof product);
}

static void poly_update(Poly1305 *poly, ZxCryptoBytes input, int padded) {
  while (input.size >= 16) {
    poly_block(poly, input.bytes, 16);
    input.bytes += 16;
    input.size -= 16;
  }
  if (input.size && padded) {
    uint8_t block[16] = {0};
    memcpy(block, input.bytes, input.size);
    poly_block(poly, block, sizeof block);
    zx_crypto_clear(block, sizeof block);
  } else if (input.size) {
    poly_block(poly, input.bytes, input.size);
  }
}

static void poly_finish(Poly1305 *poly, const uint8_t key[32], uint8_t out[16]) {
  uint64_t candidate[10], carry = 5;
  for (unsigned i = 0; i < 10; i++) {
    uint64_t value = poly->h[i] + carry;
    candidate[i] = value & 8191;
    carry = value >> 13;
  }
  uint64_t mask = 0 - carry;
  for (unsigned i = 0; i < 10; i++) {
    poly->h[i] = (candidate[i] & mask) | (poly->h[i] & ~mask);
  }
  uint32_t buffer = 0;
  unsigned bits = 0, at = 0;
  carry = 0;
  for (unsigned i = 0; i < 16; i++) {
    while (bits < 8) {
      buffer |= (uint32_t)poly->h[at++] << bits;
      bits += 13;
    }
    uint64_t value = (buffer & 255) + key[16 + i] + carry;
    out[i] = (uint8_t)value;
    carry = value >> 8;
    buffer >>= 8;
    bits -= 8;
  }
  zx_crypto_clear(poly, sizeof *poly);
  zx_crypto_clear(candidate, sizeof candidate);
}

void zx_crypto_poly1305(const uint8_t key[32], ZxCryptoBytes input, uint8_t out[16]) {
  Poly1305 poly = poly_start(key);
  poly_update(&poly, input, 0);
  poly_finish(&poly, key, out);
}

static void aead_tag(const uint8_t key[32], const uint8_t nonce[12], ZxCryptoBytes text,
                     ZxCryptoBytes aad, uint8_t out[16]) {
  uint8_t block[64], lengths[16];
  zx_crypto_chacha20_block(key, nonce, 0, block);
  Poly1305 poly = poly_start(block);
  poly_update(&poly, aad, 1);
  poly_update(&poly, text, 1);
  store64le(lengths, aad.size);
  store64le(lengths + 8, text.size);
  poly_block(&poly, lengths, sizeof lengths);
  poly_finish(&poly, block, out);
  zx_crypto_clear(block, sizeof block);
}

static int aead_key(const uint8_t key[32], ZxCryptoBytes nonce, uint8_t subkey[32],
                    uint8_t iv[12]) {
  if (nonce.size == 24) {
    zx_crypto_hchacha20(key, nonce.bytes, subkey);
    memset(iv, 0, 4);
    memcpy(iv + 4, nonce.bytes + 16, 8);
    return 1;
  }
  if (nonce.size != 12) {
    return 0;
  }
  memcpy(subkey, key, 32);
  memcpy(iv, nonce.bytes, 12);
  return 1;
}

int zx_crypto_seal(const uint8_t key[32], ZxCryptoBytes nonce, ZxCryptoBytes plain,
                   ZxCryptoBytes aad, uint8_t *out) {
  uint8_t subkey[32], iv[12];
  if (!counter_fits(1, plain.size) || !aead_key(key, nonce, subkey, iv)) {
    return 0;
  }
  zx_crypto_chacha20(subkey, iv, 1, plain, out);
  aead_tag(subkey, iv, (ZxCryptoBytes){out, plain.size}, aad, out + plain.size);
  zx_crypto_clear(subkey, sizeof subkey);
  return 1;
}

int zx_crypto_open(const uint8_t key[32], ZxCryptoBytes nonce, ZxCryptoBytes sealed,
                   ZxCryptoBytes aad, uint8_t *out) {
  uint8_t subkey[32], iv[12], expected[16];
  if (sealed.size < sizeof expected ||
      !counter_fits(1, sealed.size - sizeof expected) ||
      !aead_key(key, nonce, subkey, iv)) {
    return 0;
  }
  size_t length = sealed.size - sizeof expected;
  ZxCryptoBytes ciphertext = {sealed.bytes, length};
  aead_tag(subkey, iv, ciphertext, aad, expected);
  unsigned difference = 0;
  for (size_t i = 0; i < sizeof expected; i++) {
    difference |= expected[i] ^ sealed.bytes[length + i];
  }
  if (!difference) {
    zx_crypto_chacha20(subkey, iv, 1, ciphertext, out);
  }
  zx_crypto_clear(subkey, sizeof subkey);
  zx_crypto_clear(expected, sizeof expected);
  return difference == 0;
}
