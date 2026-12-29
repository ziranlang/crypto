# Changelog

## Unreleased

- C99 cache keys can use `EVP_Digest` with `EVP_sha256()` through `<openssl/evp.h>`.

- ARMv7 builds group SHA-256 rounds in eights with Clang.

- `openFiles` decrypts ChaCha20-Poly1305 files into another file, without the bytes passing through the program.
- C programs hash in pieces with `zx_crypto_sha256_init`, `update` and `final`, without allocation; `createSha256` uses the same code.
- Add a portable, bounded SHA-256 stream to the existing `sha256` entry. Updates borrow validated byte arrays; finish and close erase private state and reject further use.
