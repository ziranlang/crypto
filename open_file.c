#include "open_file.h"

#ifdef _WIN32
#include "platform/windows/host.h"
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { TAG = 16 };

#ifdef _WIN32
static FILE *open_path(const char *path, const char *mode) {
  WCHAR *name = zx_windows_path(path), *how = zx_windows_wide(mode);
  FILE *file = name && how ? _wfopen(name, how) : NULL;
  free(name);
  free(how);
  return file;
}

static void remove_path(const char *path) {
  WCHAR *name = zx_windows_path(path);
  if (name) {
    DeleteFileW(name);
  }
  free(name);
}

static int rename_path(const char *path, const char *target) {
  WCHAR *from = zx_windows_path(path), *to = zx_windows_path(target);
  int renamed = from && to && MoveFileExW(from, to, MOVEFILE_REPLACE_EXISTING);
  free(from);
  free(to);
  return renamed;
}
#else
static FILE *open_path(const char *path, const char *mode) {
  return fopen(path, mode);
}

static void remove_path(const char *path) {
  remove(path);
}

static int rename_path(const char *path, const char *target) {
  return !rename(path, target);
}
#endif

/* The whole file for the caller to free, or NULL when it is too short or too long. */
static uint8_t *read_file(const char *path, size_t *size) {
  FILE *file = open_path(path, "rb");
  uint8_t *bytes = NULL;
  long length = file && !fseek(file, 0, SEEK_END) ? ftell(file) : -1;
  if (length >= TAG && length <= (long)ZX_CRYPTO_FILE_LIMIT &&
      !fseek(file, 0, SEEK_SET)) {
    *size = (size_t)length;
    bytes = malloc(*size);
    if (bytes && fread(bytes, 1, *size, file) != *size) {
      free(bytes);
      bytes = NULL;
    }
  }
  if (file) {
    fclose(file);
  }
  return bytes;
}

/* Nothing of a part is written before its tag was checked. */
static int open_part(const ZxCryptoSealedFile *part, FILE *output) {
  size_t size = 0;
  uint8_t *sealed = read_file(part->source, &size);
  uint8_t *plain = sealed ? malloc(size - TAG + 1) : NULL;
  int ok = plain &&
           zx_crypto_open(part->key, part->nonce, (ZxCryptoBytes){sealed, size},
                          part->aad, plain) &&
           fwrite(plain, 1, size - TAG, output) == size - TAG;
  free(sealed);
  free(plain);
  return ok;
}

int zx_crypto_open_files(const ZxCryptoSealedFile *parts, size_t count,
                         const char *target) {
  static const char ending[] = ".opening";
  size_t length = strlen(target);
  char *partial = count ? malloc(length + sizeof ending) : NULL;
  if (!partial) {
    return 0;
  }
  memcpy(partial, target, length);
  memcpy(partial + length, ending, sizeof ending);
  FILE *output = open_path(partial, "wb");
  int ok = output != NULL;
  for (size_t i = 0; ok && i < count; i++) {
    ok = open_part(&parts[i], output);
  }
  if (output) {
    ok = !fclose(output) && ok && rename_path(partial, target);
    if (!ok) {
      remove_path(partial);
    }
  }
  free(partial);
  return ok;
}
