#include <assert.h>
#include <ziran_value.h>

int main(void) {
  zx_value hash = zxv_call0(zxv_import("../stream.c", "createSha256"));
  zxv_method1(hash, "update", zxv_list(zxv_number(97)));
  zxv_method1(hash, "update", zxv_list(zxv_number(98), zxv_number(99)));
  zx_value actual = zxv_call1(zxv_import("ziran/bytes/hex", "encodeHex"),
                              zxv_method0(hash, "finish"));
  assert(zxv_equal(
      actual,
      zxv_string("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")));
  zxv_method0(hash, "close");
  zxv_print(zxv_string("PASS: C99 SHA-256 stream"));
  return 0;
}
