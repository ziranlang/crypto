#include "ziran_crypto.h"
#include <string.h>

static uint8_t gf_multiply(uint8_t a, uint8_t b) {
  uint8_t product = 0;
  for (int bit = 0; bit < 8; bit++) {
    product ^= (uint8_t)(-(b & 1) & a);
    uint8_t carry = (uint8_t)-(a >> 7);
    a = (uint8_t)((a << 1) ^ (carry & 0x1b));
    b >>= 1;
  }
  return product;
}

static uint8_t gf_inverse(uint8_t value) {
  uint8_t square = gf_multiply(value, value);
  uint8_t result = square;
  for (int step = 0; step < 6; step++) {
    square = gf_multiply(square, square);
    result = gf_multiply(result, square);
  }
  return result;
}

static uint8_t rotate_left(uint8_t value, int shift) {
  return (uint8_t)((value << shift) | (value >> (8 - shift)));
}

static uint8_t substitute(uint8_t value) {
  uint8_t inverse = gf_inverse(value);
  return (uint8_t)(inverse ^ rotate_left(inverse, 1) ^ rotate_left(inverse, 2) ^
                   rotate_left(inverse, 3) ^ rotate_left(inverse, 4) ^ 0x63);
}

static uint8_t substitute_inverse(uint8_t value) {
  uint8_t mixed = (uint8_t)(rotate_left(value, 1) ^ rotate_left(value, 3) ^
                            rotate_left(value, 6) ^ 0x05);
  return gf_inverse(mixed);
}

static void expand_key(const uint8_t key[32], uint8_t schedule[240]) {
  memcpy(schedule, key, 32);
  uint8_t round_constant = 1;
  for (int word = 8; word < 60; word++) {
    uint8_t temp[4];
    memcpy(temp, schedule + (word - 1) * 4, 4);
    if (word % 8 == 0) {
      uint8_t first = temp[0];
      temp[0] = (uint8_t)(substitute(temp[1]) ^ round_constant);
      temp[1] = substitute(temp[2]);
      temp[2] = substitute(temp[3]);
      temp[3] = substitute(first);
      round_constant = gf_multiply(round_constant, 2);
    } else if (word % 8 == 4) {
      for (int i = 0; i < 4; i++) {
        temp[i] = substitute(temp[i]);
      }
    }
    for (int i = 0; i < 4; i++) {
      schedule[word * 4 + i] = (uint8_t)(schedule[(word - 8) * 4 + i] ^ temp[i]);
    }
  }
}

static void decrypt_block(const uint8_t schedule[240], const uint8_t in[16],
                          uint8_t out[16]) {
  uint8_t state[16];
  for (int i = 0; i < 16; i++) {
    state[i] = (uint8_t)(in[i] ^ schedule[224 + i]);
  }
  for (int round = 13; round >= 0; round--) {
    uint8_t shifted[16];
    for (int column = 0; column < 4; column++) {
      for (int row = 0; row < 4; row++) {
        shifted[((column + row) % 4) * 4 + row] = state[column * 4 + row];
      }
    }
    for (int i = 0; i < 16; i++) {
      state[i] = (uint8_t)(substitute_inverse(shifted[i]) ^ schedule[round * 16 + i]);
    }
    if (round) {
      for (int column = 0; column < 4; column++) {
        uint8_t *c = state + column * 4;
        uint8_t a0 = c[0], a1 = c[1], a2 = c[2], a3 = c[3];
        c[0] = (uint8_t)(gf_multiply(a0, 14) ^ gf_multiply(a1, 11) ^
                         gf_multiply(a2, 13) ^ gf_multiply(a3, 9));
        c[1] = (uint8_t)(gf_multiply(a0, 9) ^ gf_multiply(a1, 14) ^
                         gf_multiply(a2, 11) ^ gf_multiply(a3, 13));
        c[2] = (uint8_t)(gf_multiply(a0, 13) ^ gf_multiply(a1, 9) ^
                         gf_multiply(a2, 14) ^ gf_multiply(a3, 11));
        c[3] = (uint8_t)(gf_multiply(a0, 11) ^ gf_multiply(a1, 13) ^
                         gf_multiply(a2, 9) ^ gf_multiply(a3, 14));
      }
    }
  }
  memcpy(out, state, 16);
  zx_crypto_clear(state, sizeof state);
}

void zx_crypto_aes256_decrypt_block(const uint8_t key[32], const uint8_t in[16],
                                    uint8_t out[16]) {
  uint8_t schedule[240];
  expand_key(key, schedule);
  decrypt_block(schedule, in, out);
  zx_crypto_clear(schedule, sizeof schedule);
}

static int base64_value(uint8_t c) {
  if (c >= 'A' && c <= 'Z') {
    return c - 'A';
  }
  if (c >= 'a' && c <= 'z') {
    return c - 'a' + 26;
  }
  if (c >= '0' && c <= '9') {
    return c - '0' + 52;
  }
  return c == '+' ? 62 : c == '/' ? 63 : -1;
}

static size_t base64_decode(const uint8_t *text, size_t length, uint8_t *out) {
  uint32_t bits = 0;
  int count = 0, padding = 0;
  size_t used = 0;
  for (size_t i = 0; i < length; i++) {
    uint8_t c = text[i];
    if (c == ' ' || (c >= 9 && c <= 13)) {
      continue;
    }
    if (c == '=') {
      padding++;
      continue;
    }
    int value = base64_value(c);
    if (value < 0 || padding) {
      return 0;
    }
    bits = (bits << 6) | (uint32_t)value;
    if (++count == 4) {
      out[used++] = (uint8_t)(bits >> 16);
      out[used++] = (uint8_t)(bits >> 8);
      out[used++] = (uint8_t)bits;
      bits = 0;
      count = 0;
    }
  }
  if (count == 1 || padding > 2 || (count && count + padding != 4) ||
      (!count && padding)) {
    return 0;
  }
  if (count == 2) {
    out[used++] = (uint8_t)(bits >> 4);
  } else if (count == 3) {
    out[used++] = (uint8_t)(bits >> 10);
    out[used++] = (uint8_t)(bits >> 2);
  }
  return used;
}

static void pbkdf2_sha512(ZxCryptoBytes password, const uint8_t salt[8],
                          uint32_t rounds, uint8_t out[64]) {
  uint8_t counter[4] = {0, 0, 0, 1};
  ZxCryptoBytes input[] = {{salt, 8}, {counter, 4}};
  uint8_t previous[64];
  zx_crypto_hmac(ZX_CRYPTO_SHA512, password, input, 2, previous);
  memcpy(out, previous, 64);
  ZxCryptoBytes digest = {previous, sizeof previous};
  for (uint32_t round = 1; round < rounds; round++) {
    zx_crypto_hmac(ZX_CRYPTO_SHA512, password, &digest, 1, previous);
    for (int i = 0; i < 64; i++) {
      out[i] ^= previous[i];
    }
  }
  zx_crypto_clear(previous, sizeof previous);
}

size_t zx_crypto_openssl_decrypt(const uint8_t *text, size_t length,
                                 ZxCryptoBytes passphrase, uint32_t rounds,
                                 uint8_t *out) {
  size_t size = base64_decode(text, length, out);
  if (size < 32 || (size - 16) % 16 || memcmp(out, "Salted__", 8) || !rounds) {
    zx_crypto_clear(out, size);
    return 0;
  }
  uint8_t salt[8], derived[64], schedule[240], previous[16], block[16];
  memcpy(salt, out + 8, 8);
  pbkdf2_sha512(passphrase, salt, rounds, derived);
  expand_key(derived, schedule);
  memcpy(previous, derived + 32, 16);
  size_t plain = size - 16;
  for (size_t at = 0; at < plain; at += 16) {
    uint8_t cipher[16];
    memcpy(cipher, out + 16 + at, 16);
    decrypt_block(schedule, cipher, block);
    for (int i = 0; i < 16; i++) {
      out[at + i] = (uint8_t)(block[i] ^ previous[i]);
    }
    memcpy(previous, cipher, 16);
  }
  uint8_t pad = out[plain - 1];
  uint8_t bad = (uint8_t)((pad == 0) | (pad > 16));
  for (int i = 1; i <= 16; i++) {
    uint8_t inside = (uint8_t)(i <= pad);
    bad |= (uint8_t)(inside & (out[plain - i] != pad));
  }
  zx_crypto_clear(derived, sizeof derived);
  zx_crypto_clear(schedule, sizeof schedule);
  zx_crypto_clear(previous, sizeof previous);
  zx_crypto_clear(block, sizeof block);
  if (bad) {
    zx_crypto_clear(out, size);
    return 0;
  }
  zx_crypto_clear(out + plain - pad, size - (plain - pad));
  return plain - pad;
}
