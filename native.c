#include "open_file.h"
#include "ziran_crypto.h"
#include "zx/numeric_views.h"
#include "zx/runtime.h"
#include "zx/sha256.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

static uint8_t *buffer(size_t size) {
  uint8_t *bytes = malloc(size ? size : 1);
  if (!bytes) {
    zx_error("out of memory");
  }
  return bytes;
}

static void release(ZxCryptoBytes *spans, size_t count) {
  for (size_t i = 0; i < count; i++) {
    uint8_t *bytes = (uint8_t *)spans[i].bytes;
    zx_crypto_clear(bytes, spans[i].size);
    free(bytes);
  }
}

static int integer(ZxValue value, double first, double last) {
  return value.type == ZX_NUMBER && value.number >= first && value.number <= last &&
         floor(value.number) == value.number;
}

static int read_arrays(const ZxValue *args, size_t count, ZxCryptoBytes *spans) {
  for (size_t i = 0; i < count; i++) {
    ZxValue value = args[i];
    int kind = 0;
    size_t count = 0;
    const void *elements = zx_numeric_elements(value, &kind, &count);
    if (elements && kind == ZX_TA_U8) {
      /* A Uint8Array supplies its bytes directly. */
      uint8_t *copy = buffer(count);
      memcpy(copy, elements, count);
      spans[i] = (ZxCryptoBytes){copy, count};
      continue;
    }
    if (value.type != ZX_ARRAY) {
      release(spans, i);
      return 0;
    }
    size_t size = value.heap->length;
    uint8_t *bytes = buffer(size);
    for (size_t j = 0; j < size; j++) {
      ZxValue byte = value.heap->items[j];
      if (!integer(byte, 0, 255)) {
        zx_crypto_clear(bytes, j);
        free(bytes);
        release(spans, i);
        return 0;
      }
      bytes[j] = (uint8_t)byte.number;
    }
    spans[i] = (ZxCryptoBytes){bytes, size};
  }
  return 1;
}

static ZxValue result(ZxRuntime *r, uint8_t *bytes, size_t size) {
  ZxValue result = zx_array(r, NULL, 0);
  for (size_t i = 0; i < size; i++) {
    zx_set(r, result, zx_number((double)i), zx_number(bytes[i]));
  }
  zx_crypto_clear(bytes, size);
  return result;
}

static ZxValue hash(ZxRuntime *r, const ZxValue *args, size_t count, ZxCryptoHash type,
                    int keyed) {
  ZxCryptoBytes spans[2];
  size_t needed = keyed ? 2 : 1;
  if (count != needed || !read_arrays(args, needed, spans)) {
    return zx_void();
  }
  uint8_t output[64];
  if (keyed) {
    zx_crypto_hmac(type, spans[0], spans + 1, 1, output);
  } else {
    zx_crypto_digest(type, spans, 1, output);
  }
  release(spans, needed);
  return result(r, output, zx_crypto_digest_size(type));
}

#define HASH_BINDING(name, type, keyed)                                                \
  static ZxValue name(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t count) { \
    (void)self;                                                                        \
    return hash(r, args, count, type, keyed);                                          \
  }

HASH_BINDING(digest_sha1, ZX_CRYPTO_SHA1, 0)
HASH_BINDING(digest_sha256, ZX_CRYPTO_SHA256, 0)
HASH_BINDING(digest_sha512, ZX_CRYPTO_SHA512, 0)
HASH_BINDING(hmac_sha1, ZX_CRYPTO_SHA1, 1)
HASH_BINDING(hmac_sha256, ZX_CRYPTO_SHA256, 1)
HASH_BINDING(hmac_sha512, ZX_CRYPTO_SHA512, 1)

static ZxValue sha256(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t count) {
  (void)self;
  size_t length;
  char *text = zx_check_string(r, args, count, 0, &length, "crypto.sha256");
  char hex[65];
  zx_sha256_hex(text, length, hex);
  zx_crypto_clear(text, length);
  free(text);
  return zx_utf8(r, hex);
}

static ZxValue hkdf_sha256(ZxRuntime *r, ZxValue self, const ZxValue *args,
                           size_t count) {
  (void)self;
  ZxCryptoBytes spans[3];
  if (count != 4 || !integer(args[3], 0, 8160) || !read_arrays(args, 3, spans)) {
    return zx_void();
  }
  size_t length = (size_t)args[3].number;
  uint8_t *out = buffer(length);
  zx_crypto_hkdf_sha256(spans[0], spans[1], spans[2], out, length);
  release(spans, 3);
  ZxValue bytes = result(r, out, length);
  free(out);
  return bytes;
}

static ZxValue blake2b(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t count) {
  (void)self;
  if (count < 2 || !integer(args[1], 1, 64)) {
    return zx_void();
  }
  ZxCryptoBytes spans[2] = {0};
  ZxValue maybe_key = count > 2 ? args[2] : zx_void();
  int keyed = maybe_key.type != ZX_VOID;
  if (keyed && (maybe_key.type != ZX_ARRAY || maybe_key.heap->length > 64)) {
    return zx_void();
  }
  ZxValue array_args[] = {args[0], maybe_key};
  if (!read_arrays(array_args, keyed ? 2 : 1, spans)) {
    return zx_void();
  }
  uint8_t out[64];
  size_t length = (size_t)args[1].number;
  zx_crypto_blake2b(spans[0], spans[1], out, length);
  release(spans, 2);
  return result(r, out, length);
}

static int array_size(ZxValue value, size_t expected) {
  return value.type == ZX_ARRAY && value.heap->length == expected;
}

static ZxValue chacha20_block(ZxRuntime *r, ZxValue self, const ZxValue *args,
                              size_t count) {
  (void)self;
  ZxCryptoBytes spans[2];
  if (count != 3 || !array_size(args[0], 32) || !array_size(args[1], 12) ||
      !integer(args[2], 0, UINT32_MAX) || !read_arrays(args, 2, spans)) {
    return zx_void();
  }
  uint8_t out[64];
  zx_crypto_chacha20_block(spans[0].bytes, spans[1].bytes, (uint32_t)args[2].number,
                           out);
  release(spans, 2);
  return result(r, out, sizeof out);
}

static ZxValue chacha20(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t count) {
  (void)self;
  if (count != 4 || !array_size(args[0], 32) || !array_size(args[1], 12) ||
      !integer(args[2], 0, UINT32_MAX)) {
    return zx_void();
  }
  ZxCryptoBytes spans[3];
  ZxValue arrays[] = {args[0], args[1], args[3]};
  if (!read_arrays(arrays, 3, spans)) {
    return zx_void();
  }
  size_t length = spans[2].size;
  uint8_t *out = buffer(length);
  int ok = zx_crypto_chacha20(spans[0].bytes, spans[1].bytes, (uint32_t)args[2].number,
                              spans[2], out);
  release(spans, 3);
  ZxValue bytes = ok ? result(r, out, length) : zx_void();
  free(out);
  return bytes;
}

static ZxValue hchacha20(ZxRuntime *r, ZxValue self, const ZxValue *args,
                         size_t count) {
  (void)self;
  ZxCryptoBytes spans[2];
  if (count != 2 || !array_size(args[0], 32) || !array_size(args[1], 16) ||
      !read_arrays(args, 2, spans)) {
    return zx_void();
  }
  uint8_t out[32];
  zx_crypto_hchacha20(spans[0].bytes, spans[1].bytes, out);
  release(spans, 2);
  return result(r, out, sizeof out);
}

static ZxValue poly1305(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t count) {
  (void)self;
  ZxCryptoBytes spans[2];
  if (count != 2 || !array_size(args[0], 32) || !read_arrays(args, 2, spans)) {
    return zx_void();
  }
  uint8_t out[16];
  zx_crypto_poly1305(spans[0].bytes, spans[1], out);
  release(spans, 2);
  return result(r, out, sizeof out);
}

static ZxValue aead(ZxRuntime *r, const ZxValue *args, size_t count, size_t nonce,
                    int opening) {
  ZxCryptoBytes spans[4];
  if (count != 4 || !array_size(args[0], 32) || !array_size(args[1], nonce) ||
      args[2].type != ZX_ARRAY) {
    return zx_void();
  }
  size_t size = args[2].heap->length;
  if ((opening ? size < 16 : size > SIZE_MAX - 16) || !read_arrays(args, 4, spans)) {
    return zx_void();
  }
  size_t length = opening ? size - 16 : size + 16;
  uint8_t *out = buffer(length);
  int ok = opening ? zx_crypto_open(spans[0].bytes, spans[1], spans[2], spans[3], out)
                   : zx_crypto_seal(spans[0].bytes, spans[1], spans[2], spans[3], out);
  release(spans, 4);
  ZxValue bytes = ok ? result(r, out, length) : zx_void();
  free(out);
  return bytes;
}

#define AEAD_BINDING(name, nonce, opening)                                             \
  static ZxValue name(ZxRuntime *r, ZxValue self, const ZxValue *args, size_t count) { \
    (void)self;                                                                        \
    return aead(r, args, count, nonce, opening);                                       \
  }

AEAD_BINDING(seal_chacha20, 12, 0)
AEAD_BINDING(open_chacha20, 12, 1)
AEAD_BINDING(seal_xchacha20, 24, 0)
AEAD_BINDING(open_xchacha20, 24, 1)

enum { SEALED_FILES = 1024 };

static char *file_name(ZxRuntime *r, ZxValue value) {
  size_t size = 0;
  char *text = value.type == ZX_STRING ? zx_to_utf8_bytes(r, value, &size) : NULL;
  if (text && (!size || strlen(text) != size)) {
    free(text);
    return NULL;
  }
  return text;
}

static ZxValue open_files(ZxRuntime *r, ZxValue self, const ZxValue *args,
                          size_t count) {
  (void)self;
  size_t parts = count == 2 && args[0].type == ZX_ARRAY ? args[0].heap->length : 0;
  char *target = parts && parts <= SEALED_FILES ? file_name(r, args[1]) : NULL;
  ZxCryptoSealedFile *files = target ? calloc(parts, sizeof *files) : NULL;
  ZxCryptoBytes(*spans)[3] = files ? calloc(parts, sizeof *spans) : NULL;
  size_t ready = 0;
  for (; spans && ready < parts; ready++) {
    ZxValue part = args[0].heap->items[ready];
    if (part.type != ZX_OBJECT) {
      break;
    }
    ZxValue bytes[] = {zx_get(r, part, zx_utf8(r, "key")),
                       zx_get(r, part, zx_utf8(r, "nonce")),
                       zx_get(r, part, zx_utf8(r, "aad"))};
    char *source = file_name(r, zx_get(r, part, zx_utf8(r, "source")));
    if (!source || !array_size(bytes[0], 32) || !array_size(bytes[1], 12) ||
        !read_arrays(bytes, 3, spans[ready])) {
      free(source);
      break;
    }
    files[ready] = (ZxCryptoSealedFile){spans[ready][0].bytes, spans[ready][1],
                                        spans[ready][2], source};
  }
  int ok = parts && ready == parts && zx_crypto_open_files(files, parts, target);
  while (ready--) {
    release(spans[ready], 3);
    free((char *)files[ready].source);
  }
  free(spans);
  free(files);
  free(target);
  return zx_boolean(ok);
}

static ZxValue openssl_decrypt(ZxRuntime *r, ZxValue self, const ZxValue *args,
                               size_t count) {
  (void)self;
  if (count != 3 || args[0].type != ZX_STRING || args[1].type != ZX_STRING ||
      !integer(args[2], 1, 10000000) || args[0].heap->length > 65536 ||
      args[1].heap->length > 1024) {
    return zx_void();
  }
  size_t text_size = 0, pass_size = 0;
  char *text = zx_to_utf8_bytes(r, args[0], &text_size);
  char *pass = zx_to_utf8_bytes(r, args[1], &pass_size);
  uint8_t *plain = buffer(text_size);
  ZxCryptoBytes passphrase = {(const uint8_t *)pass, pass_size};
  size_t size =
      text_size > 65536 || pass_size > 1024
          ? 0
          : zx_crypto_openssl_decrypt((const uint8_t *)text, text_size, passphrase,
                                      (uint32_t)args[2].number, plain);
  int valid = size > 0;
  for (size_t i = 0; i < size; i++) {
    valid &= plain[i] != 0;
  }
  ZxValue value = valid ? zx_utf8_bytes(r, (const char *)plain, size) : zx_void();
  zx_crypto_clear(plain, text_size);
  zx_crypto_clear(pass, pass_size);
  free(plain);
  free(pass);
  free(text);
  return value;
}

void zx_crypto_register_pbkdf2(ZxRuntime *r);

void zx_crypto_register(ZxRuntime *r, void *host) {
  (void)host;
  zx_crypto_register_pbkdf2(r);
  zx_register_native(r, "crypto.digestSha1", digest_sha1);
  zx_register_native(r, "crypto.digestSha256", digest_sha256);
  zx_register_native(r, "crypto.digestSha512", digest_sha512);
  zx_register_native(r, "crypto.sha256", sha256);
  zx_register_native(r, "crypto.hmacSha1", hmac_sha1);
  zx_register_native(r, "crypto.hmacSha256", hmac_sha256);
  zx_register_native(r, "crypto.hmacSha512", hmac_sha512);
  zx_register_native(r, "crypto.hkdfSha256", hkdf_sha256);
  zx_register_native(r, "crypto.blake2b", blake2b);
  zx_register_native(r, "crypto.chacha20Block", chacha20_block);
  zx_register_native(r, "crypto.chacha20", chacha20);
  zx_register_native(r, "crypto.hchacha20", hchacha20);
  zx_register_native(r, "crypto.poly1305", poly1305);
  zx_register_native(r, "crypto.sealChacha20", seal_chacha20);
  zx_register_native(r, "crypto.openChacha20", open_chacha20);
  zx_register_native(r, "crypto.openChacha20Files", open_files);
  zx_register_native(r, "crypto.sealXchacha20", seal_xchacha20);
  zx_register_native(r, "crypto.openXchacha20", open_xchacha20);
  zx_register_native(r, "crypto.openSslDecrypt", openssl_decrypt);
  static const ZxGuestBinding guest_sha256[] = {
      {"crypto.digestSha256", digest_sha256}, {"crypto.sha256", sha256}, {NULL, NULL}};
  zx_register_guest_grant(r, "crypto-sha256", guest_sha256);
}
