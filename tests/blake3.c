#include "../blake3.h"
#include <assert.h>
#include <stdio.h>

/* blake3 1.8.2 on repeating bytes 0 through 250. */
static const struct {
  size_t length;
  const char *hex;
} cases[] = {
    {0, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"},
    {1, "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213"},
    {63, "e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b"},
    {64, "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98"},
    {65, "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee"},
    {1023, "10108970eeda3eb932baac1428c7a2163b0e924c9a9e25b35bba72b28f70bd11"},
    {1024, "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7"},
    {1025, "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444"},
    {2048, "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"},
    {2049, "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030"},
    {3072, "b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd2"},
    {4097, "9b4052b38f1c5fc8b1f9ff7ac7b27cd242487b3d890d15c96a1c25b8aa0fb995"},
    {7168, "61da957ec2499a95d6b8023e2b0e604ec7f6b50e80a9678b89d2628e99ada77a"},
    {8192, "aae792484c8efe4f19e2ca7d371d8c467ffb10748d8a5a1ae579948f718a2a63"},
};

int main(void) {
  uint8_t input[8192], digest[32];
  const char *hex = "0123456789abcdef";
  ZxBlake3 state;
  zx_blake3_init(&state);
  for (unsigned i = 0; i < sizeof input; ++i) {
    input[i] = (uint8_t)(i % 251);
  }
  for (unsigned k = 0; k < sizeof cases / sizeof cases[0]; ++k) {
    for (unsigned step = 1; step <= 8192; step *= 32) {
      for (size_t pos = 0; pos < cases[k].length; pos += step) {
        size_t left = cases[k].length - pos;
        assert(zx_blake3_update(&state, input + pos, left < step ? left : step));
      }
      assert(zx_blake3_update(&state, NULL, 0));
      assert(!zx_blake3_update(&state, NULL, 1));
      zx_blake3_final(&state, digest);
      for (unsigned i = 0; i < 32; ++i) {
        assert(hex[digest[i] >> 4] == cases[k].hex[2 * i]);
        assert(hex[digest[i] & 15] == cases[k].hex[2 * i + 1]);
      }
    }
  }
  state.chunks = UINT64_MAX / 1024;
  state.blocks = 15;
  state.used = 63;
  assert(!zx_blake3_update(&state, input, 1));
  assert(state.used == 63);
  puts("BLAKE3 vectors passed");
  return 0;
}
