#include <ziran_value.h>

static void zx_module_init(void) {
  zx_value create = zxv_import("../stream.c", "createSha256");
  zx_value hex = zxv_import("ziran/bytes/hex", "encodeHex");
  zxv_export("createSha256", create);
  zxv_export("encodeHex", hex);
  zxv_export("Stream", zxv_record("createSha256", create, "encodeHex", hex));
}
