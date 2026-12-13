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
