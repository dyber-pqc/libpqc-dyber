# UOV

UOV-Is, UOV-IIIs and UOV-Vs are the UOV (Unbalanced Oil and Vinegar)
round-2 parameter sets uov-Is, uov-III and uov-V of the NIST additional
signatures process, with "classic" (uncompressed) keys:

| Name     | Upstream | (n, m), field  | Category | Public key  | Secret key  | Signature |
|----------|----------|----------------|----------|-------------|-------------|-----------|
| UOV-Is   | uov-Is   | (160, 64), GF(16)  | 1    | 412,160 B   | 348,704 B   | 96 B      |
| UOV-IIIs | uov-III  | (184, 72), GF(256) | 3    | 1,225,440 B | 1,044,320 B | 200 B     |
| UOV-Vs   | uov-V    | (244, 96), GF(256) | 5    | 2,869,440 B | 2,436,704 B | 260 B     |

The algorithm names are kept from earlier releases. The level-1 name
"UOV-Is" is the upstream uov-Is; the other level-1 set, uov-Ip
((112, 44) over GF(256)), is not exposed. UOV is still a candidate in the
NIST process, so the encodings can change; this code will follow the
specification when it does. Keys and signatures from releases before this
code was vendored are not compatible.

## Where the code comes from

`ref/` is the portable reference implementation from the UOV team's
repository, <https://github.com/pqov/pqov>, tag `round2` (commit
`49dc53c09717763759911c47c7e4c8000fda1cc5`; archive
`https://github.com/pqov/pqov/archive/49dc53c09717763759911c47c7e4c8000fda1cc5.tar.gz`,
SHA-256 `f4f45e0572b3ea5da8a3ab9a391c2aac661b79f319dc0e6aecac52db19df29dc`).
It is dedicated to the public domain under CC0 or, at the user's option,
licensed under Apache-2.0 (the repository's `LICENSE`; every file carries
`SPDX-License-Identifier: CC0 OR Apache-2.0`, except the fixsliced AES
in `aes128_4r_ffs.[ch]` by Alexandre Adomnicai, which states no licence
of its own and so falls under the repository's). The files come from `src/`, `src/ref/` and
`utils/`: the plain C build (`PROJ=ref` in the upstream Makefile), with no
AVX2, SSE, NEON or GFNI code, compiled with `_OV_CLASSIC` and without
`_4ROUND_AES_`. The changes, each noted in the file header:

- `utils_hash.h` is replaced by an adapter onto the library's incremental
  SHAKE256 (`core/common/hash/sha3.h`), the hash the reference selects by
  default. The copied context is wiped when it is finalized.
- `utils_randombytes.h` is replaced by an adapter onto
  `pqc_randombytes()`. It returns nonzero when the RNG fails, and
  `crypto_sign_keypair()` (`sign.c`) and `ov_sign()` (`ov.c`) return -2
  in that case instead of carrying on with an unfilled buffer; the glue
  reports `PQC_ERROR_RNG_FAILED`. Upstream `randombytes()` returns
  nothing.
- `config.h` no longer selects OpenSSL by default, since neither of its
  OpenSSL users (the two adapters above) is vendored.
- `namespace.h` prefixes the four fixsliced AES-128 functions by
  parameter set. Every other external symbol already goes through the
  reference's own `PQOV_NAMESPACE()` (`params.h`).

The public matrices P1 and P2 are expanded from a 16-byte public seed with
AES-128 in counter mode; the library has no AES, so the reference's own
fixsliced AES (`aes128_4r_ffs.c`, `utils_prng.c`) is kept. It only ever
sees the public seed. The upstream OpenSSL, SUPERCOP, PQM4 and liboqs
back ends, the SHAKE implementation (`fips202.c`), the file I/O helpers
and NIST's `rng.c` are not vendored.

`uov1.c`, `uov3.c` and `uov5.c` each compile the whole of `ref/` as one
translation unit for one parameter set (`uov_level.inc`) and export its
vtable as `pqov_uov_<set>_ref_vtable`; `uov.c` registers the three.
Large keys are never put on the stack: the caller supplies the key
buffers, and the reference's largest stack buffer is about 14 KB.

Like the upstream code, `blas_u32.h` reads and writes byte vectors through
`uint32_t` pointers, and so it assumes the target tolerates unaligned
32-bit accesses (x86-64 and ARM64 do).

## How it is checked

- `tests/kat/test_kat_uov` regenerates the official response files
  `KAT/Is/PQCsignKAT_348704.rsp`, `KAT/III/PQCsignKAT_1044320.rsp` and
  `KAT/V/PQCsignKAT_2436704.rsp` (100 vectors each, from NIST's AES-256
  CTR DRBG, as the upstream `PQCgenKAT_sign.c` does) and compares their
  SHA-256 with the hashes in the repository's `SHA256SUMS`, which match
  the files in the `round2` release assets `uov-round2-{Is,III,V}-KAT.tar.xz`.
  It also verifies every signature and checks that a one-bit change to
  the message or the signature is rejected. ctest runs one test per
  parameter set (`test_kat_uov_Is`, `_III`, `_V`).
- UOV is not yet in the ctgrind gate (`tests/ct/ct_gate.txt`). The
  reference marks its rejection-sampling bit and the public seed as
  public for Valgrind under `_VALGRIND_`; those annotations are not wired
  to the library's `PQC_CT_DECLASSIFY` yet.

## Updating

`vendor_uov.py` makes every change above; rerunning it on the extracted
round2 archive reproduces `ref/` exactly. To move to a new release,
download the tag's archive, update the tag and commit in the script's
docstring and file header, rerun it, review the diff, and update the
three hashes in `tests/kat/test_kat_uov.c` from the release's
`SHA256SUMS` (the lines for `KAT/Is`, `KAT/III` and `KAT/V`).
