/* SHA-256 in pieces, compared with Python's hashlib. Builds as a program of
 * Ziran and, together with hashes.c, as an ordinary native one. */
#include "../ziran_crypto.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static const struct {
  size_t size;
  const char *digest;
} vectors[] = {
    {0, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
    {1, "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"},
    {3, "94e1c77d23e949c5fe5b5309709054b595ae0ddd29b86b0b4f89ba8a7de870fe"},
    {55, "5458389fd37b67768b5f165f23d2c9022c09c6e72f11f2c2fe5758d0836e7fb2"},
    {56, "abbbbc5fbfb4258624e16b44a1ab421bf5b2a4cd1658aaed6e2c790705a5c513"},
    {63, "6c620e057c22f5d3ed1a3ddbbbfd5644b531af3d1ca9a276eadc4efbdb5122a5"},
    {64, "37fd14d59d20906ab02c3e8b5b7ccf56cd026f9ed2777c0e4b413f22bdb4823e"},
    {65, "f6cc2c6adcdc6aba12e9588dabfb605def0f1ec6def93ebaccedcaab728cae9e"},
    {119, "4d44da4b99e65c9845a922dee0c8095b902f5e06df648af0a4e0a0d461df4ea9"},
    {120, "6d9f5724077e8d4959d5a8e23f99197a21fe00ece30fa9d4f02390c82a6bf2b4"},
    {127, "3ee6defe222a8ad322e5620e07d6a2ec5e84012b1cd8d04445574ebb2b9a727a"},
    {128, "eaaa24524227b908e482a9ee3348eccbfab2e552f8859b69f8dc2ce2358651b1"},
    {129, "ce6b67fbe91b853dc29c9c6b912c06c32b807f029ec422b0b0ef4e3eed6aec58"},
    {1000, "f3f55c45264850b8475533289ff43ab81fa1eb3bf781267db645e1ce0c193379"},
    {4096, "3110f7587108b9ddafd7f94d2d5f8aa22dfde829a2996c0335b1a8929ddd2fb0"},
};

static int same(const uint8_t digest[32], const char *hex) {
  static const char digits[] = "0123456789abcdef";
  for (int i = 0; i < 32; i++) {
    if (hex[2 * i] != digits[digest[i] >> 4] ||
        hex[2 * i + 1] != digits[digest[i] & 15]) {
      return 0;
    }
  }
  return 1;
}

int main(void) {
  static const size_t pieces[] = {1, 3, 7, 63, 64, 65, 100, 1024, 4096};
  static uint8_t data[4096];
  for (size_t i = 0; i < sizeof data; i++) {
    data[i] = (uint8_t)(i * 31 % 251);
  }
  int checked = 0;
  for (size_t v = 0; v < sizeof vectors / sizeof *vectors; v++) {
    for (size_t p = 0; p < sizeof pieces / sizeof *pieces; p++) {
      ZxCryptoSha256 context;
      uint8_t digest[32];
      zx_crypto_sha256_init(&context);
      for (size_t at = 0; at < vectors[v].size; at += pieces[p]) {
        size_t left = vectors[v].size - at;
        assert(zx_crypto_sha256_update(&context, data + at,
                                       left < pieces[p] ? left : pieces[p]));
        assert(zx_crypto_sha256_update(&context, NULL, 0));
      }
      zx_crypto_sha256_final(&context, digest);
      assert(same(digest, vectors[v].digest));
      for (size_t i = 0; i < sizeof context; i++) {
        assert(!((const uint8_t *)&context)[i]);
      }
      checked++;
    }
  }
  ZxCryptoSha256 full;
  zx_crypto_sha256_init(&full);
  full.length = UINT64_MAX / 8 - 1;
  assert(!zx_crypto_sha256_update(&full, data, 2));
  assert(full.length == UINT64_MAX / 8 - 1);
  printf("PASS: SHA-256 context, %d digests\n", checked);
  return 0;
}
