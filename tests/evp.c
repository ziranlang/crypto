#include <assert.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>

static void check(const void *data, size_t count, const char *expected) {
  unsigned char digest[32], key[32];
  unsigned int size = 0;
  const char *hex = "0123456789abcdef";
  assert(EVP_Digest(data, count, digest, &size, EVP_sha256(), NULL) == 1);
  assert(size == sizeof digest);
  assert(EVP_Digest(data, count, key, NULL, EVP_sha256(), NULL) == 1);
  assert(memcmp(key, digest, sizeof key) == 0);
  for (size_t i = 0; i < sizeof digest; ++i) {
    assert(hex[digest[i] >> 4] == expected[2 * i]);
    assert(hex[digest[i] & 15] == expected[2 * i + 1]);
  }
}

int main(void) {
  unsigned char bytes[256];
  for (unsigned i = 0; i < sizeof bytes; ++i) bytes[i] = (unsigned char)i;
  check(NULL, 0, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  check("abc", 3, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  check(bytes, sizeof bytes, "40aff2e9d2d8922e47afd4648e6967497158785fbd1da870e7110266bf944880");
  puts("PASS: EVP SHA-256 cache keys");
  return 0;
}
