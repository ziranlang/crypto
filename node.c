#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <ziran_value.h>

/* The node:crypto functions for identifiers, random bytes and hashes. The
   module's native digests and the runtime's random source are passed in by
   the typed entry. RIPEMD-160 runs in portable ZX for the short inputs of
   address hashing. */
static zx_value text(const char *value) {
  return zxv_string(value);
}

static int missing(zx_value value) {
  return zxv_equal(value, zxv_undefined()) || zxv_equal(value, zxv_null());
}

static void fail(const char *message) {
  zxv_throw(zxv_error(text(message)));
}

static zx_value buffer_from(zx_value value, zx_value encoding) {
  return zxv_call2(zxv_import("ziran/bytes/buffer.c", "zx_buffer_from"), value, encoding);
}

/* Sixteen random bytes per call, as 32 hexadecimal digits. */
static zx_value random_hex(zx_value tools, double bytes) {
  zx_value random = zxv_get(tools, text("random")), hex = text("");
  for (double made = 0; made < bytes; made += 16) {
    hex = zxv_concat(hex, zxv_call0(random));
  }
  return zxv_method2(hex, "slice", zxv_number(0), zxv_number(bytes * 2));
}

static zx_value random_bytes(zx_value tools, zx_value arguments) {
  zx_value size = zxv_get(arguments, zxv_number(0));
  double count = zxv_is_number(size) ? zxv_as_number(size) : NAN;
  if (!(count >= 0 && floor(count) == count && count <= 2147483647)) {
    fail("The value of \"size\" is out of range");
  }
  return buffer_from(random_hex(tools, count), text("hex"));
}

/* A version 4 identifier: random bits with the version and variant set. */
static zx_value random_uuid(zx_value tools, zx_value arguments) {
  (void)arguments;
  zx_value hex = random_hex(tools, 16);
  unsigned variant = (unsigned)zxv_char_code(hex, 16);
  variant = variant <= '9' ? variant - '0' : variant - 'a' + 10;
  zx_value digits = text("89ab");
  zx_value result = text("");
  for (double i = 0; i < 32; i++) {
    if (i == 8 || i == 12 || i == 16 || i == 20) {
      result = zxv_concat(result, text("-"));
    }
    result = zxv_concat(
        result, i == 12   ? text("4")
                : i == 16 ? zxv_char((unsigned)zxv_char_code(digits, variant & 3))
                          : zxv_char((unsigned)zxv_char_code(hex, i)));
  }
  return result;
}

static uint32_t rotate(uint32_t value, unsigned bits) {
  return (value << bits) | (value >> (32 - bits));
}

static uint32_t mix(unsigned round, uint32_t x, uint32_t y, uint32_t z) {
  return round == 0   ? x ^ y ^ z
         : round == 1 ? (x & y) | (~x & z)
         : round == 2 ? (x | ~y) ^ z
         : round == 3 ? (x & z) | (y & ~z)
                      : x ^ (y | ~z);
}

/* RIPEMD-160 over a byte array, returning its twenty digest bytes. */
static zx_value ripemd160(zx_value bytes) {
  static const uint8_t left_word[80] = {
      0,  1, 2,  3, 4,  5,  6, 7,  8, 9,  10, 11, 12, 13, 14, 15, 7,  4,  13, 1,
      10, 6, 15, 3, 12, 0,  9, 5,  2, 14, 11, 8,  3,  10, 14, 4,  9,  15, 8,  1,
      2,  7, 0,  6, 13, 11, 5, 12, 1, 9,  11, 10, 0,  8,  12, 4,  13, 3,  7,  15,
      14, 5, 6,  2, 4,  0,  5, 9,  7, 12, 2,  10, 14, 1,  3,  8,  11, 6,  15, 13};
  static const uint8_t right_word[80] = {
      5,  14, 7,  0,  9,  2,  11, 4,  13, 6, 15, 8, 1,  10, 3,  12, 6, 11, 3, 7,
      0,  13, 5,  10, 14, 15, 8,  12, 4,  9, 1,  2, 15, 5,  1,  3,  7, 14, 6, 9,
      11, 8,  12, 2,  10, 0,  4,  13, 8,  6, 4,  1, 3,  11, 15, 0,  5, 12, 2, 13,
      9,  7,  10, 14, 12, 15, 10, 4,  1,  5, 8,  7, 6,  2,  13, 14, 0, 3,  9, 11};
  static const uint8_t left_shift[80] = {
      11, 14, 15, 12, 5, 8,  7,  9,  11, 13, 14, 15, 6,  7,  9,  8,  7,  6,  8,  13,
      11, 9,  7,  15, 7, 12, 15, 9,  11, 7,  13, 12, 11, 13, 6,  7,  14, 9,  13, 15,
      14, 8,  13, 6,  5, 12, 7,  5,  11, 12, 14, 15, 14, 15, 9,  8,  9,  14, 5,  6,
      8,  6,  5,  12, 9, 15, 5,  11, 6,  8,  13, 12, 5,  12, 13, 14, 11, 8,  5,  6};
  static const uint8_t right_shift[80] = {
      8,  9,  9,  11, 13, 15, 15, 5, 7,  7,  8,  11, 14, 14, 12, 6,  9,  13, 15, 7,
      12, 8,  9,  11, 7,  7,  12, 7, 6,  15, 13, 11, 9,  7,  15, 11, 8,  6,  6,  14,
      12, 13, 5,  14, 13, 13, 7,  5, 15, 5,  8,  11, 14, 14, 6,  14, 6,  9,  12, 9,
      12, 5,  15, 8,  8,  5,  12, 9, 12, 5,  14, 6,  8,  13, 6,  5,  15, 13, 11, 11};
  static const uint32_t left_constant[5] = {0, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc,
                                            0xa953fd4e};
  static const uint32_t right_constant[5] = {0x50a28be6, 0x5c4dd124, 0x6d703ef3,
                                             0x7a6d76e9, 0};
  uint32_t state[5] = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0};
  double length = zxv_length(bytes);
  double padded = (floor((length + 8) / 64) + 1) * 64;
  for (double block = 0; block < padded; block += 64) {
    uint32_t words[16];
    for (unsigned i = 0; i < 16; i++) {
      uint32_t word = 0;
      for (unsigned j = 0; j < 4; j++) {
        double at = block + i * 4 + j;
        uint32_t byte = at < length
                            ? (uint32_t)zxv_as_number(zxv_get(bytes, zxv_number(at)))
                        : at == length ? 0x80
                                       : 0;
        if (at >= padded - 8) {
          /* The message length in bits, low byte first. */
          double shift = at - (padded - 8);
          byte = (uint32_t)fmod(floor(length * 8 / pow(256, shift)), 256);
        }
        word |= byte << (8 * j);
      }
      words[i] = word;
    }
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3], e = state[4];
    uint32_t p = a, q = b, r = c, s = d, t = e;
    for (unsigned i = 0; i < 80; i++) {
      unsigned round = i / 16;
      uint32_t next =
          rotate(a + mix(round, b, c, d) + words[left_word[i]] + left_constant[round],
                 left_shift[i]) +
          e;
      a = e;
      e = d;
      d = rotate(c, 10);
      c = b;
      b = next;
      next = rotate(p + mix(4 - round, q, r, s) + words[right_word[i]] +
                        right_constant[round],
                    right_shift[i]) +
             t;
      p = t;
      t = s;
      s = rotate(r, 10);
      r = q;
      q = next;
    }
    uint32_t sum = state[1] + c + s;
    state[1] = state[2] + d + t;
    state[2] = state[3] + e + p;
    state[3] = state[4] + a + q;
    state[4] = state[0] + b + r;
    state[0] = sum;
  }
  zx_value digest = zxv_array();
  for (unsigned i = 0; i < 20; i++) {
    zxv_method1(digest, "push", zxv_number((state[i / 4] >> (8 * (i % 4))) & 255));
  }
  return digest;
}

/* Data is kept until digest, which may be called once. */
static zx_value hash_update(zx_value state, zx_value arguments) {
  if (zxv_truth(zxv_get(state, text("done")))) {
    fail("Digest already called");
  }
  zx_value data = zxv_get(arguments, zxv_number(0));
  if (zxv_is_string(data)) {
    data = buffer_from(data, zxv_get(arguments, zxv_number(1)));
  }
  zxv_method1(zxv_get(state, text("parts")), "push", data);
  return zxv_get(state, text("hash"));
}

static zx_value hash_digest(zx_value state, zx_value arguments) {
  if (zxv_truth(zxv_get(state, text("done")))) {
    fail("Digest already called");
  }
  zxv_set(state, text("done"), zxv_boolean(1));
  zx_value data = zxv_call1(zxv_import("ziran/bytes/buffer.c", "zx_buffer_concat"),
                            zxv_get(state, text("parts")));
  zx_value native = zxv_get(state, text("digest"));
  zx_value bytes = missing(native) ? ripemd160(data) : zxv_call1(native, data);
  if (!zxv_is_array(bytes)) {
    fail("Digest is unavailable on this host");
  }
  zx_value digest = buffer_from(bytes, zxv_undefined());
  zx_value encoding = zxv_get(arguments, zxv_number(0));
  return missing(encoding) ? digest
                           : zxv_call1(zxv_get(digest, text("toString")), encoding);
}

static zx_value create_hash(zx_value tools, zx_value arguments) {
  zx_value name = zxv_get(arguments, zxv_number(0));
  if (!zxv_is_string(name)) {
    fail("The \"algorithm\" argument must be of type string");
  }
  zx_value algorithm = zxv_method0(name, "toLowerCase");
  zx_value native = zxv_get(zxv_get(tools, text("digests")), algorithm);
  if (missing(native) && !zxv_equal(algorithm, text("ripemd160"))) {
    fail("Digest method not supported");
  }
  zx_value state =
      zxv_record("parts", zxv_array(), "done", zxv_boolean(0), "digest", native);
  zx_value hash = zxv_record("update", zxv_bind(hash_update, state), "digest",
                             zxv_bind(hash_digest, state));
  zxv_set(state, text("hash"), hash);
  return hash;
}

/* Tools: {random, digests} from the typed entry. */
zx_value zx_crypto_node(zx_value tools) {
  return zxv_record("randomBytes", zxv_bind(random_bytes, tools), "randomUUID",
                    zxv_bind(random_uuid, tools), "createHash",
                    zxv_bind(create_hash, tools));
}
