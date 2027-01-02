# Changelog

## Unreleased

- ZX callers in other languages can link the streaming SHA-256 functions from `hashes.c`.

- C99 callers can hash streamed files and in-memory bytes with unkeyed BLAKE3-256.

- C99 callers can compare 32-byte tags with `zx_crypto_equal32` without an early exit.

- C99 cache keys can use `EVP_Digest` with `EVP_sha256()` through `<openssl/evp.h>`.

- GCC on x86-64 unrolls portable SHA-256 rounds for speed. Clang on ARMv7 groups them in eights.

- `openFiles` decrypts ChaCha20-Poly1305 files into another file, without the bytes passing through the program.
- C programs hash in pieces with `zx_crypto_sha256_init`, `update` and `final`, without allocation; `createSha256` uses the same code.
- Add a portable, bounded SHA-256 stream to the existing `sha256` entry. Updates borrow validated byte arrays; finish and close erase private state and reject further use.
