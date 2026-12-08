# Crypto source review

Reviewed the seven current TypeScript primitives and their package entry map on
December 8, 2026. The report records the source digests and the Git baseline.
This is a Codex-assisted internal review of the implementation and its public
API. It does not establish cryptographic validation or side-channel resistance.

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

The reviewed algorithms provide symmetric primitives and hashing. They do not
establish a post-quantum authentication or key-establishment protocol. NIST IR
8547 distinguishes symmetric algorithms and hash security properties from the
public-key migration schedule. SHA-256 has a 128-bit classical collision
security claim, distinct from its preimage claim. NSA's CNSA 2.0 suite for US
National Security Systems specifies other symmetric and hash algorithms. See
[NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) and the
[NSA CNSA Suite](https://www.nsa.gov/Resources/CNSA-Suite/).

Open findings and exact coverage are in [report.json](report.json).
