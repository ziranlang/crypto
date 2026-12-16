# SHA-3 and SHAKE core

`sha3.h` implements the byte-oriented streaming sponge from NIST FIPS 202
(August 2015), https://csrc.nist.gov/pubs/fips/202/final. All four SHA-3
digest sizes and both SHAKE rates share one Keccak-f[1600] permutation.
The header has no host, allocation, display or Python dependencies. Callers
supply a standard rate (72, 104, 136, 144 or 168 bytes) and domain suffix
(6 for SHA-3, 31 for SHAKE).

Existing Ziran `digest32.h` and `sha512.h` own the other hash block functions;
neither implements Keccak. `blake2b.ts` is a different algorithm. This header
extends their portable C99 architecture. State occupies 208 bytes on ordinary
64-bit hosts; finalization uses a snapshot. Lane byte accesses use shifts
rather than host-endian casts.

CPython v3.13.5 `Modules/sha3module.c` (PSF license) was inspected for its six
constructors, copying, fixed versus variable output and buffer rules. It uses
HACL*; no HACL* or CPython code is copied here. This implementation expresses
the standard directly under the package BSD-3-Clause license. Python object
and argument semantics belong in `ziran/python:sha3` and reuse this core.

The SDK's `tests/python-sha3-core.py` compares all six algorithms with CPython
at input/output rate boundaries, including split updates and repeated digest
calls. Adapter examples and the Python coverage fixture provide separate
functional evidence, without claiming complete Python conformance.
