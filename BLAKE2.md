# Shared BLAKE2 streaming core

`blake2.h` extends this module's existing BLAKE2b compression implementation
from `hashes.c` into a portable streaming core for BLAKE2b and BLAKE2s. The
existing `zx_crypto_blake2b` API uses that same core, including keyed mode.
The caller supplies the standard parameter block; the core handles pending
final blocks, counters, last-node flags and non-destructive finalization.
Python argument conversion and object methods stay in `ziran/python`.

The reuse review covered [RFC 7693](https://www.rfc-editor.org/rfc/rfc7693),
the [official BLAKE2 reference implementation](https://github.com/BLAKE2/BLAKE2/tree/master/ref)
(Samuel Neves, 2012, choice of CC0, OpenSSL or Apache 2.0), and CPython
3.13.5's [BLAKE2 wrapper](https://github.com/python/cpython/tree/v3.13.5/Modules/_blake2)
(public-domain wrapper notice). No external implementation was copied into
this module. Extending the existing BSD-3-Clause C99 code keeps one
implementation for ordinary crypto callers and Python compatibility.

`tests/python-blake2-core.py` in the SDK compares both variants with CPython
at input block boundaries, keyed and unkeyed, with variable digest sizes,
salt, personalization and tree parameters. Snapshot finalization is checked
after split updates, including an empty final update.
