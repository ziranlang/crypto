/* Seals and opens files; tests/open_file.py builds and starts it in an empty folder. */
#include "../open_file.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint8_t *load(const char *name, size_t *size) {
  FILE *file = fopen(name, "rb");
  assert(file);
  uint8_t *bytes = malloc(1 << 20);
  *size = fread(bytes, 1, 1 << 20, file);
  fclose(file);
  return bytes;
}

static void store(const char *name, const uint8_t *bytes, size_t size) {
  FILE *file = fopen(name, "wb");
  assert(file && fwrite(bytes, 1, size, file) == size && !fclose(file));
}

static void same(const char *name, const uint8_t *bytes, size_t size, int times) {
  size_t length;
  uint8_t *found = load(name, &length);
  assert(length == size * (size_t)times);
  for (int i = 0; i < times; i++) {
    assert(!memcmp(found + size * (size_t)i, bytes, size));
  }
  free(found);
}

int main(void) {
  enum { SIZE = 300001 };

  static uint8_t plain[SIZE], sealed[SIZE + 16];
  uint8_t key[32], nonce_bytes[12] = {0};
  for (int i = 0; i < SIZE; i++) {
    plain[i] = (uint8_t)(i * 31 + (i >> 9));
  }
  for (int i = 0; i < 32; i++) {
    key[i] = (uint8_t)(i * 5);
  }
  ZxCryptoBytes nonce = {nonce_bytes, 12}, aad = {(const uint8_t *)"abc", 3},
                other = {(const uint8_t *)"abd", 3}, none = {NULL, 0};
  zx_crypto_seal(key, nonce, (ZxCryptoBytes){plain, SIZE}, aad, sealed);
  store("sealed", sealed, sizeof sealed);
  assert(zx_crypto_open_file(key, nonce, aad, "sealed", "plain ä", 0));
  same("plain ä", plain, SIZE, 1);
  assert(zx_crypto_open_file(key, nonce, aad, "sealed", "plain ä", 1));
  same("plain ä", plain, SIZE, 2);
  assert(!zx_crypto_open_file(key, nonce, other, "sealed", "plain ä", 0));
  sealed[70] ^= 1;
  store("changed", sealed, sizeof sealed);
  store("short", sealed, 15);
  assert(!zx_crypto_open_file(key, nonce, aad, "changed", "plain ä", 0));
  assert(!zx_crypto_open_file(key, nonce, aad, "short", "plain ä", 0));
  assert(!zx_crypto_open_file(key, nonce, aad, "missing", "plain ä", 0));
  same("plain ä", plain, SIZE, 2);
  assert(!zx_crypto_open_file(key, nonce, aad, "sealed", "missing/plain", 0));
  zx_crypto_seal(key, nonce, none, none, sealed);
  store("empty", sealed, 16);
  assert(zx_crypto_open_file(key, nonce, none, "empty", "nothing", 0));
  same("nothing", plain, 0, 1);
  puts("crypto: files open");
  return 0;
}
