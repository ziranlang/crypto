# Crypto

Hashing, HMAC, key derivation and ChaCha20-Poly1305 encryption. Each entry
binds the module's native provider.

## Node hashes and random values

The `node` entry provides `createHash`, `randomBytes` and `randomUUID` for
programs written for Node. Map `node:crypto` to `ziran/crypto/node`.

`createHash(name)` supports `sha1`, `sha256`, `sha512` and `ripemd160`.
`update` accepts text with an optional encoding, or bytes, and can be called
repeatedly. `digest()` returns a buffer and `digest(encoding)` returns text.
A hash can be digested once. `randomBytes(size)` returns a buffer from the
runtime's random source, and `randomUUID()` returns a version 4 identifier.
Ciphers, signatures, HMAC objects and streaming are outside this entry.

## C99 cache keys

`<openssl/evp.h>` supports the OpenSSL one-shot SHA-256 call used by the
Xcode audio and image caches. This source adapter uses the existing Ziran
SHA-256 stream with stack storage and requires no OpenSSL library on ZX.

```c
unsigned char key[32];
int ok = EVP_Digest(data, length, key, NULL, EVP_sha256(), NULL);
```

`length` counts bytes, including embedded zeros. A null input is valid for
zero bytes. Success returns 1 and writes 32 bytes. An optional `unsigned int *`
fourth argument receives 32. Invalid arguments, unsupported methods, non-null
engines and lengths rejected by the stream return 0.

Run `../../ziran run tests/evp.c` from this module. To compare with system
OpenSSL, run `cc -std=c99 tests/evp.c -lcrypto -o build/evp-host && build/evp-host`
after creating `build/`.

## Incremental SHA-256

C programs include `ziran_crypto.h` and call `zx_crypto_sha256_init`,
`zx_crypto_sha256_update` for each piece and `zx_crypto_sha256_final`. The caller
owns the `ZxCryptoSha256` context; nothing is allocated.

`openFiles` from `ziran/crypto/chacha20-poly1305` decrypts files of at most 64 MiB each
into one other file, which appears only when all of them are unchanged.
`python3 tests/open_file.py` checks it with the sanitizers.

`createSha256` from `ziran/crypto/sha256` creates an owned stream with
`update(number[])`, `finish(): number[]` and `close()`. Updates borrow and validate
the complete input before changing state; input arrays can be reused immediately.
The stream retains eight state words, one 64-byte block and an exact byte count,
regardless of input length. `finish` returns the standard 32 digest bytes once.
Both `finish` and idempotent `close` erase retained state; subsequent updates or
finishes throw. Always close in a `finally` block when processing can fail.

The portable C99 adapter reuses this module's BSD-licensed SHA-256 compression
and `digest32.h` padding. It has no platform digest or file-I/O dependency.
Photos encrypted-original staging and streamed file-integrity checks are the
two intended callers; each retains its own cancellation and file-lifetime policy.
The existing Node compatibility hash entry retains its documented behavior.

Run `python3 tests/stream_check.py` for standard vectors, invalid-input and
closed-state behavior, independent streams, borrowed input mutation and 78
length/partition comparisons with Python's standard `hashlib`. The runner checks
current source, saved ZX and a native executable derived from that same image.
It also runs C99, JavaScript, Python and Java clients on those execution paths.
The retained Lua client is unavailable until Lua is restored through `ziran/lua`
and is not counted as passing. Compiler/runner changes invalidate the run.
Use `--frontend typescript`, `c99`, `javascript`, `python` or `java` to check
one segment during concurrent SDK work. Each segment retains all three execution
paths and its own compiler, runner and runtime-archive hash guard.

## BLAKE3 fingerprints in C99

Include `blake3.h` for the unkeyed 32-byte hash. Call `zx_blake3_init` on a
`ZxBlake3`, feed byte ranges with `zx_blake3_update`, then call
`zx_blake3_final` with a 32-byte output buffer. Finalization resets the state.
Update returns zero without consuming input for a null nonempty range or if
the stream would exceed 2^64 − 1 bytes. `tests/blake3.c` runs as C99 and ZX.

The implementation follows the unkeyed mode of BLAKE3 1.8.2. Its portable C
implementation and Rust crate (CC0-1.0 or Apache-2.0, with an optional LLVM
exception) provided the reference behavior and vectors. This header keeps
32-bit lanes and the last 64-byte block in the caller's state. The existing
BLAKE2 stream has a different tree and finalization protocol. No CPU dispatch,
keyed mode or extendable output is needed for these fingerprints.
