# NTRU

NTRU-HPS-2048-509, NTRU-HPS-2048-677, NTRU-HPS-4096-821 and NTRU-HRSS-701
are the round 3 NTRU parameter sets `ntruhps2048509`, `ntruhps2048677`,
`ntruhps4096821` and `ntruhrss701` (NIST security categories 1, 3, 5 and
3). NTRU was a finalist in round 3 of the NIST PQC process and was not
selected for standardization; the round 3 specification is final for
this code.

| Parameter set | Public key | Secret key | Ciphertext | Shared secret |
|---------------|-----------:|-----------:|-----------:|--------------:|
| NTRU-HPS-2048-509 | 699 | 935 | 699 | 32 |
| NTRU-HPS-2048-677 | 930 | 1,234 | 930 | 32 |
| NTRU-HPS-4096-821 | 1,230 | 1,590 | 1,230 | 32 |
| NTRU-HRSS-701 | 1,138 | 1,450 | 1,138 | 32 |

## Where the code comes from

`ref/` is the reference implementation from the round 3 NIST submission
package, <https://ntru.org/release/NIST-PQ-Submission-NTRU-20201016.tar.gz>
(linked from ntru.org; SHA-256
`a71686f095e9982b8c6e124b88496d6671d1a4d7a107404f3e3733cc8090d5c7`),
directory `Reference_Implementation/crypto_kem`. The package's
`Optimized_Implementation` is a copy of it; the AVX2 code in
`Additional_Implementations` is not used.

The package carries no licence statement of its own. Its C sources are
those of the NTRU team's repository, <https://github.com/jschanck/ntru>,
at commit `6d1f44f53670b917c3bec9c93a17c43ea806df3d` (2020-10-16, the
package's date): every `.c` and `.h` file that the package's four
directories share with the repository's `ref-<set>` directories is
identical, except that `kem.c` includes NIST's `rng.h` where the
repository has `randombytes.h`. That repository is released under CC0 1.0
(its `LICENSE`), which is compatible with the library's Apache-2.0 OR MIT. Archive of that commit (GitHub tarball):
SHA-256 `44c29c28c63d55e2215402c674ab8aac033881bedcbd2a3ed1262fc162f42e84`.
Later commits in that repository change the multiplication and other
internals; they are not the round 3 code.

The files were copied with these changes, each summarized in the file
header:

- `poly_rq_mul.c`: the schoolbook multiplication computed
  `a->coeffs[x] * b->coeffs[y]` on two `uint16_t` values, which C
  promotes to `int`; a product above `INT_MAX` (both factors above
  46,340, say) is signed overflow, which is undefined behaviour.
  Coefficients are not reduced between operations (for example
  `poly_Rq_inv` multiplies by `-a`), so it happens in ordinary use:
  UndefinedBehaviorSanitizer stops the first KAT vector with
  `61507 * 36855 cannot be represented in type 'int'`. Each product is
  now formed in `uint32_t` and truncated to 16 bits; only the product
  mod 2^16 is used, so the result is the same.
- `kem.c`: `crypto_kem_keypair` and `crypto_kem_enc` ignored the result
  of `randombytes()`. They now return -1 if it fails, rather than make a
  key or a ciphertext from an unfilled buffer.
- `owcpa.h` declared `owcpa_keypair` with `seed[NTRU_SEEDBYTES]` while
  `owcpa.c` defines it with `seed[NTRU_SAMPLE_FG_BYTES]`, and `pack3.c`
  defined `poly_S3_tobytes`/`poly_S3_frombytes` with
  `msg[NTRU_OWCPA_MSGBYTES]` while `poly.h` declares
  `msg[NTRU_PACK_TRINARY_BYTES]`. GCC's `-Warray-parameter` (in `-Wall`)
  rejects the mismatches; the declarations now agree, as upstream made
  them after round 3. No generated code changes.
- `fips202.h` and `rng.h` are replaced by adapters onto the library's
  SHA3-256 and `pqc_randombytes()`. The reference uses no other hash.
- `params.h` and `api.h` in `ref/` are stubs that select
  `ref/<set>/params.h` and `ref/<set>/api.h` from `NTRU_SET_ID`;
  `packq.c` selects `packq2048.c`, `packq4096.c` or `packq8192.c` (the
  package's per-set `packq.c`, which depends only on q) from `NTRU_Q`.
  `namespace.h` defines the reference's own `CRYPTO_NAMESPACE` hook to
  prefix every external symbol with the set's name, e.g.
  `pqc_ntruhps2048509_poly_Rq_mul`.

Not copied: `fips202.c`, `rng.c` (NIST's KAT DRBG), `PQCgenKAT_kem.c`,
`Makefile` and `api_bytes.h` (a copy of `api.h`'s sizes).

`ntruhps2048509.c`, `ntruhps2048677.c`, `ntruhps4096821.c` and
`ntruhrss701.c` each compile the whole of `ref/` as one translation unit
for one parameter set (`ntru_set.inc`) and export its vtable; `ntru.c`
registers the four. Three reference files define a static `mod3` and two
a static `both_negative_mask`; `ntru_set.inc` renames each with a macro
around its `#include` so they can share the translation unit.

Decapsulation always returns `PQC_OK`: an invalid ciphertext yields the
implicit-rejection secret SHA3-256(s || c), where s is the last 32 bytes
of the secret key.

## How it is checked

- `tests/kat/test_kat_ntru` regenerates the official response files
  `KAT/ntruhps2048509/PQCkemKAT_935.rsp`,
  `KAT/ntruhps2048677/PQCkemKAT_1234.rsp`,
  `KAT/ntruhps4096821/PQCkemKAT_1590.rsp` and
  `KAT/ntruhrss701/PQCkemKAT_1450.rsp` (100 vectors each, from NIST's
  AES-256 CTR DRBG) and compares their SHA-256 with the published
  files'. It also decapsulates every vector and checks implicit
  rejection, for ciphertexts modified in their first bytes, their middle
  and an unused bit of the last byte, against SHA3-256(s || c) computed
  in the test.
- `tests/unit/test_security_audit` checks that decapsulating a corrupted
  NTRU-HPS-2048-509 ciphertext returns the same status as a valid one,
  and a deterministic secret that differs from the real one; the KEM
  round-trip tests cover all four sets.

NTRU is in the constant-time gate (`tests/ct/ct_gate.txt`). Under
ctgrind (`tests/ct`) all four sets are clean with gcc -O2 and clang -O2
on x86-64, with no annotation and no change to the reference: the
fixed-weight sampler sorts with a constant-time network, the inversions
are Bernstein-Yang constant-time loops, and decapsulation selects the
rejection secret with a mask.

## Updating

There will be no new round 3 release. `vendor_ntru.py` makes every change
above; rerunning it on the extracted package reproduces `ref/` exactly.
To vendor from another source, check its KATs against the hashes in
`tests/kat/test_kat_ntru.c` first.
