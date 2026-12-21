#include "digest32.h"
#include <math.h>
#include <ziran_value.h>

/* A private closure retains eight state words, one block and an exact 64-bit
 * byte count split into two 32-bit words. Input is never retained. */
static void fail(const char *message) {
  zxv_throw(zxv_error(zxv_string(message)));
}

static uint32_t word(zx_value state, unsigned index) {
  return (uint32_t)zxv_as_number(zxv_get(state, zxv_number(index)));
}

static void put(zx_value state, unsigned index, uint32_t value) {
  zxv_set(state, zxv_number(index), zxv_number(value));
}

static void active(zx_value state) {
  if (word(state, 74)) {
    fail("SHA-256 stream is closed");
  }
}

static zx_value close_stream(zx_value state, zx_value arguments) {
  (void)arguments;
  for (unsigned i = 0; i < 74; i++) {
    put(state, i, 0);
  }
  put(state, 74, 1);
  return zxv_undefined();
}

static zx_value update(zx_value state, zx_value arguments) {
  active(state);
  zx_value input = zxv_get(arguments, zxv_number(0));
  if (!zxv_is_array(input)) {
    fail("SHA-256 update requires bytes");
  }
  double size = zxv_length(input);
  for (double i = 0; i < size; i++) {
    zx_value byte = zxv_get(input, zxv_number(i));
    double n = zxv_is_number(byte) ? zxv_as_number(byte) : -1;
    if (!(n >= 0 && n <= 255 && floor(n) == n)) {
      fail("SHA-256 update requires bytes");
    }
  }
  uint64_t previous = ((uint64_t)word(state, 73) << 32) | word(state, 72);
  if (size > (double)(UINT64_MAX / 8 - previous)) {
    fail("SHA-256 input exceeds its length limit");
  }
  uint32_t words[8];
  uint8_t block[64];
  for (unsigned i = 0; i < 8; i++) {
    words[i] = word(state, i);
  }
  unsigned used = (unsigned)(previous % 64);
  for (unsigned i = 0; i < used; i++) {
    block[i] = (uint8_t)word(state, i + 8);
  }
  for (double i = 0; i < size; i++) {
    block[used++] = (uint8_t)zxv_as_number(zxv_get(input, zxv_number(i)));
    if (used == 64) {
      zx_sha256_compress(words, block);
      used = 0;
    }
  }
  for (unsigned i = 0; i < 8; i++) {
    put(state, i, words[i]);
  }
  for (unsigned i = 0; i < 64; i++) {
    put(state, i + 8, i < used ? block[i] : 0);
  }
  uint64_t length = previous + (uint64_t)size;
  put(state, 72, (uint32_t)length);
  put(state, 73, (uint32_t)(length >> 32));
  memset(words, 0, sizeof words);
  memset(block, 0, sizeof block);
  return zxv_undefined();
}

static zx_value finish(zx_value state, zx_value arguments) {
  active(state);
  uint32_t words[8];
  uint8_t block[64];
  for (unsigned i = 0; i < 8; i++) {
    words[i] = word(state, i);
  }
  for (unsigned i = 0; i < 64; i++) {
    block[i] = (uint8_t)word(state, i + 8);
  }
  uint64_t length = ((uint64_t)word(state, 73) << 32) | word(state, 72);
  zx_digest32_finish(ZX_CRYPTO_SHA256, words, block, length % 64, length);
  zx_value bytes = zxv_array();
  for (unsigned i = 0; i < 32; i++) {
    zxv_set(bytes, zxv_number(i),
            zxv_number((words[i / 4] >> (24 - 8 * (i % 4))) & 255));
  }
  close_stream(state, arguments);
  memset(words, 0, sizeof words);
  memset(block, 0, sizeof block);
  return bytes;
}

static zx_value create(zx_value unused, zx_value arguments) {
  (void)unused;
  (void)arguments;
  zx_value state = zxv_array();
  for (unsigned i = 0; i < 75; i++) {
    put(state, i, i < 8 ? zx_sha256_initial[i] : 0);
  }
  return zxv_record("update", zxv_bind(update, state), "finish",
                    zxv_bind(finish, state), "close", zxv_bind(close_stream, state));
}

static void zx_module_init(void) {
  zxv_type_source("export interface Sha256Stream { update(bytes: number[]): void; "
                  "finish(): number[]; close(): void; }\n"
                  "export declare function createSha256(): Sha256Stream;");
  zxv_export("createSha256", zxv_bind(create, zxv_undefined()));
}
