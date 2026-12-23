/* Seals and opens files; tests/open_file.py builds and starts it in an empty folder. */
#include "../open_file.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <sys/resource.h>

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

static void same(const char *name, const uint8_t *bytes, size_t size) {
  size_t length;
  uint8_t *found = load(name, &length);
  assert(length == size && !memcmp(found, bytes, size));
  free(found);
}

static void gone(const char *name) {
  assert(!fopen(name, "rb"));
}

int main(void) {
  enum { SIZE = 300001 };

  static uint8_t plain[SIZE], sealed[SIZE + 16], twice[2 * SIZE];
  uint8_t key[32], other_key[32] = {1}, zero[12] = {0};
  for (int i = 0; i < SIZE; i++) {
    plain[i] = twice[i] = twice[i + SIZE] = (uint8_t)(i * 31 + (i >> 9));
  }
  for (int i = 0; i < 32; i++) {
    key[i] = (uint8_t)(i * 5);
  }
  ZxCryptoBytes nonce = {zero, 12}, first = {(const uint8_t *)"part 0", 6},
                second = {(const uint8_t *)"part 1", 6}, all = {plain, SIZE};
  zx_crypto_seal(key, nonce, all, first, sealed);
  store("first", sealed, sizeof sealed);
  store("cut", sealed, sizeof sealed - 1000);
  store("short", sealed, 15);
  sealed[70] ^= 1;
  store("changed", sealed, sizeof sealed);
  zx_crypto_seal(other_key, nonce, all, second, sealed);
  store("second", sealed, sizeof sealed);
  zx_crypto_seal(key, nonce, (ZxCryptoBytes){plain, 0}, first, sealed);
  store("nothing", sealed, 16);

  ZxCryptoSealedFile parts[] = {{key, nonce, first, "first"},
                                {other_key, nonce, second, "second"}};
  assert(zx_crypto_open_files(parts, 1, "photo \u00e4"));
  same("photo \u00e4", plain, SIZE);
  assert(zx_crypto_open_files(parts, 2, "photo \u00e4"));
  same("photo \u00e4", twice, 2 * SIZE);
  gone("photo \u00e4.opening");

  /* A file that cannot be opened whole leaves the old one and nothing beside it. */
  const char *bad[] = {"changed", "cut", "short", "missing", "first"};
  for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
    parts[1] = (ZxCryptoSealedFile){key, nonce, i == 4 ? second : first, bad[i]};
    assert(!zx_crypto_open_files(parts, 2, "photo \u00e4"));
    assert(!zx_crypto_open_files(parts + 1, 1, "new"));
    same("photo \u00e4", twice, 2 * SIZE);
    gone("photo \u00e4.opening");
    gone("new");
    gone("new.opening");
  }
  assert(!zx_crypto_open_files(parts, 1, "missing/new"));
  assert(!zx_crypto_open_files(parts, 0, "new"));

  /* No room for the second half. */
  parts[1] = (ZxCryptoSealedFile){other_key, nonce, second, "second"};
  signal(SIGXFSZ, SIG_IGN);
  struct rlimit room = {SIZE + 1000, RLIM_INFINITY};
  assert(!setrlimit(RLIMIT_FSIZE, &room));
  assert(!zx_crypto_open_files(parts, 2, "photo \u00e4"));
  assert(!zx_crypto_open_files(parts, 2, "new"));
  same("photo \u00e4", twice, 2 * SIZE);
  gone("photo \u00e4.opening");
  gone("new");
  gone("new.opening");

  /* What an interrupted run left behind is no obstacle. */
  store("new.opening", plain, 1000);
  assert(zx_crypto_open_files(parts, 1, "new"));
  same("new", plain, SIZE);
  parts[0].source = "nothing";
  assert(zx_crypto_open_files(parts, 1, "empty"));
  same("empty", plain, 0);
  puts("crypto: files open");
  return 0;
}
