#include "sha256_stream.h"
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

static void load(zx_value state, ZxCryptoSha256 *context) {
  for (unsigned i = 0; i < 8; i++) {
    context->state[i] = word(state, i);
  }
  for (unsigned i = 0; i < 64; i++) {
    context->block[i] = (uint8_t)word(state, i + 8);
  }
  context->length = ((uint64_t)word(state, 73) << 32) | word(state, 72);
}

/* Keep only the bytes that wait for the rest of their block. */
static void store(zx_value state, ZxCryptoSha256 *context) {
  unsigned used = (unsigned)(context->length % 64);
  for (unsigned i = 0; i < 8; i++) {
    put(state, i, context->state[i]);
  }
  for (unsigned i = 0; i < 64; i++) {
    put(state, i + 8, i < used ? context->block[i] : 0);
  }
  put(state, 72, (uint32_t)context->length);
  put(state, 73, (uint32_t)(context->length >> 32));
  memset(context, 0, sizeof *context);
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
  ZxCryptoSha256 context;
  load(state, &context);
  if (size > (double)(UINT64_MAX / 8 - context.length)) {
    fail("SHA-256 input exceeds its length limit");
  }
  uint8_t piece[64];
  unsigned used = 0;
  for (double i = 0; i < size; i++) {
    piece[used++] = (uint8_t)zxv_as_number(zxv_get(input, zxv_number(i)));
    if (used == sizeof piece || i + 1 == size) {
      zx_crypto_sha256_update(&context, piece, used);
      used = 0;
    }
  }
  store(state, &context);
  memset(piece, 0, sizeof piece);
  return zxv_undefined();
}

static zx_value finish(zx_value state, zx_value arguments) {
  active(state);
  ZxCryptoSha256 context;
  uint8_t digest[32];
  load(state, &context);
  zx_crypto_sha256_final(&context, digest);
  zx_value bytes = zxv_array();
  for (unsigned i = 0; i < 32; i++) {
    zxv_set(bytes, zxv_number(i), zxv_number(digest[i]));
  }
  close_stream(state, arguments);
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
