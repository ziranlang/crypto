#include "open_file.h"
#include "ziran_crypto.h"

#ifdef _WIN32
#include "platform/windows/host.h"
#endif

#include <stdio.h>
#include <stdlib.h>

enum { TAG = 16 };

static FILE *open_path(const char *path, const char *mode) {
#ifdef _WIN32
  WCHAR *name = zx_windows_wide(path), *how = zx_windows_wide(mode);
  FILE *file = name && how ? _wfopen(name, how) : NULL;
  free(name);
  free(how);
  return file;
#else
  return fopen(path, mode);
#endif
}

/* The whole file for the caller to free, or NULL when it is too long. */
static uint8_t *read_file(const char *path, size_t *size) {
  FILE *file = open_path(path, "rb");
  uint8_t *bytes = file ? malloc(ZX_CRYPTO_FILE_LIMIT + 1) : NULL;
  *size = bytes ? fread(bytes, 1, ZX_CRYPTO_FILE_LIMIT + 1, file) : 0;
  int whole = *size >= TAG && *size <= ZX_CRYPTO_FILE_LIMIT && !ferror(file);
  if (file) {
    fclose(file);
  }
  if (!whole) {
    free(bytes);
    return NULL;
  }
  return bytes;
}

int zx_crypto_open_file(const uint8_t key[32], ZxCryptoBytes nonce, ZxCryptoBytes aad,
                        const char *source, const char *target, int append) {
  size_t size = 0;
  uint8_t *sealed = read_file(source, &size);
  uint8_t *plain = sealed ? malloc(size - TAG + 1) : NULL;
  int ok =
      plain && zx_crypto_open(key, nonce, (ZxCryptoBytes){sealed, size}, aad, plain);
  FILE *file = ok ? open_path(target, append ? "ab" : "wb") : NULL;
  if (file) {
    ok = fwrite(plain, 1, size - TAG, file) == size - TAG;
    ok = !fclose(file) && ok;
  } else {
    ok = 0;
  }
  free(sealed);
  free(plain);
  return ok;
}
