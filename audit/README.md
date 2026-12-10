# Crypto source review

Source follow-up at `c7c2a9e`. Reviewed the typed bindings, byte conversion,
SHA update, padding and HMAC, HKDF, BLAKE2b, ChaCha20 counter limit,
Poly1305 carry and tag handling, PBKDF2 work and shared derivation state.
Seal builds the authenticated data and length input. Open scans every tag
byte before decrypting. The HKDF entry caps output at 8160 bytes. Native
copies and secret work buffers are generally cleared. Runtime byte arrays
and implementation temporaries still hold secret values. Browser worker code
and source archive build were read at Tao 3cf0a05. Algorithm validation and
native or Wasm timing were outside scope.

## Earlier provider review

The report records the current source digests and Git baseline for the
TypeScript primitives, native and browser providers, and package entry map.
The Codex-assisted internal review covers the implementation and public API.
Cryptographic validation and target-specific side-channel measurements are
outside its scope.

`chacha20.ts` validates key and nonce sizes and rejects use beyond the 32-bit
counter space. `chacha20-poly1305.ts` computes the tag over padded associated data,
ciphertext and their little-endian lengths. `open` compares all 16 tag bytes and
only decrypts after the comparison succeeds. The fixed source-level comparison
does not establish constant-time execution through Tao's runtime or native compiler.
`hkdf.ts` checks the requested length against RFC 5869's 255 SHA-256 block limit.

Applications arrange unique nonces per key for ChaCha20-Poly1305. The raw
ChaCha20 and Poly1305 APIs also require callers to manage counter ranges and
one-time keys. XChaCha clears its derived subkey array on return. The HMAC,
HKDF, ChaCha20 and Poly1305 implementations retain intermediate values in
managed arrays or local variables without guaranteed secure erasure. Array
overwrites do not cover copies, native registers or runtime allocations.

The BLAKE2b API bounds digest length to 1–64 bytes and accepts a key of up to
64 bytes. It encodes the key in a padded first block and sets the final-block
flag as specified for sequential hashing. Keyed operations leave managed array
copies until garbage collection. [RFC 7693](https://www.rfc-editor.org/rfc/rfc7693.html)

The native PBKDF2 provider calls OpenSSL and the browser provider calls Web
Crypto. Each provider allows one outstanding runtime job and consumes a
completed result once. Cancellation discards the result. The underlying
computation can continue until the provider releases the slot. Both backends
clear mutable buffers. The serialized password and result have managed string
lifetimes. Salt generation and work factors for new stored records belong to
the caller's storage policy. Linux and Chromium tests compared output with a
separate implementation and exercised cancellation and request boundaries. An
arm64 Android cross-build also completed.
[RFC 8018](https://www.rfc-editor.org/rfc/rfc8018.html),
[NIST SP 800-132](https://csrc.nist.gov/pubs/sp/800/132/final),
[W3C Web Cryptography API](https://www.w3.org/TR/WebCryptoAPI/#pbkdf2)

The SHA-1 and SHA-512 implementations validate input bytes and share
big-endian padding. SHA-1 uses 64-byte blocks. SHA-512 uses 128-byte blocks
and pairs of 32-bit limbs with carries from the low limb. The shared HMAC
implementation hashes keys longer than the selected block size, applies the
inner and outer pads, and returns the full digest. These routines buffer the
entire input and retain managed copies of key-derived values.
[FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final),
[RFC 2104](https://www.rfc-editor.org/rfc/rfc2104)

Tao's ZX runtime matched 102 independent Python digest, HMAC and invalid-byte
comparisons across the three SHA variants. The checks include padding and key
block boundaries. A separate ZX run matched all 18 RFC 6238 example codes.
The HMAC implementations also matched 288 cases against Node's crypto library.

SHA-1 is present for compatibility with existing authenticator credentials.
The public digest and HMAC entries leave algorithm selection to callers.
RFC 6238 specifies SHA-256 and SHA-512 variants for time-based one-time
passwords. NIST plans to end use of SHA-1 for applying cryptographic
protection by December 31, 2030. Keep new uses on the SHA-2 variants.
[RFC 6238](https://www.rfc-editor.org/rfc/rfc6238),
[NIST SHA-1 transition notice](https://www.nist.gov/news-events/news/2022/12/nist-transitioning-away-sha-1-all-applications)

The reviewed algorithms provide symmetric primitives and hashing. They do not
establish a post-quantum authentication or key-establishment protocol. NIST IR
8547 distinguishes symmetric algorithms and hash security properties from the
public-key migration schedule. SHA-256 has a 128-bit classical collision
security claim, distinct from its preimage claim. NSA's CNSA 2.0 suite for US
National Security Systems specifies other symmetric and hash algorithms. See
[NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) and the
[NSA CNSA Suite](https://www.nsa.gov/Resources/CNSA-Suite/).

Open findings and exact coverage are in [report.json](report.json).

The Android host dependency follow-up reviewed `0cec30f`.
The shared host resolves app Java classes through the application class
loader on native-created threads. The provider source files matched
their review hashes and the manifest pins match the current cohort.

The package dependency follow-up reviewed `2ff0203`. The
manifest aligns the exact dependency commits with the shared C bytes
revision. The previously reviewed provider source hashes matched.

The SDK follow-up reviewed `1e33a85`. The Text pin retains UTF-8 encoding
and shared JSON source behavior. The JSON revision is a compiler-output
version, with a separate public predicate issue that affects type checking
in consumers.

The declaration refresh advances the peer manifest pins for
ziran/bytes@346b36e1d0ea, ziran/host@3e9b517b8be8, ziran/json@1c684f56d21c,
ziran/text@699ee8292af7.

## OpenSSL vault follow-up

Follow-up at `bc273f6`. Added openssl.c and openssl.ts. openSslDecrypt accepts
the base64 output of openssl enc -aes-256-cbc -md sha512 -pbkdf2 -iter N -a,
skips whitespace, checks the Salted__ header, derives a 48-byte key and IV with
PBKDF2-HMAC-SHA512 and decrypts AES-256-CBC. The AES S-box and its inverse are
computed with GF(2^8) arithmetic instead of table lookups. The binding bounds
the text to 64 KiB, the passphrase to 1024 bytes and the work factor to
10,000,000, rejects bad padding and plaintext containing NUL, and clears the
key, IV, round keys and plaintext buffers. Local checks matched the FIPS-197
AES-256 decryption vector and decrypted vaults written by the openssl command
line with wrapped, single-line and CRLF base64, one and several blocks and two
work factors, under AddressSanitizer and UndefinedBehaviorSanitizer. Wrong
passphrases, a changed ciphertext byte, invalid base64, NUL plaintext and a zero
work factor returned undefined. The file compiled for Android arm64 and armv7.
The browser build was not run.

### CRYPTO-07 OpenSSL enc vaults are unauthenticated CBC

Medium severity. `openssl.c`, `native.c`.

The openssl enc format has no authentication tag. A wrong passphrase is detected
only by PKCS#7 padding, which about one wrong passphrase in 256 satisfies; the
binding then rejects plaintext containing NUL, as the legacy CLI did, but other
garbage can still decode. The padding check runs on the local vault only.

Use openSslDecrypt only to read existing legacy vaults on the device that owns
them, and store new secrets with an authenticated construction such as
XChaCha20-Poly1305.

The manifest follow-up at `937c7508e32a` verified the description edit.
All other manifest fields and reviewed source fingerprints matched.
