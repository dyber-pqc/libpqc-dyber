# CROSS

CROSS (Codes and Restricted Objects Signature Scheme) is a candidate in
round 2 of NIST's additional digital signature process. The library
provides the six RSDP parameter sets of CROSS v2.2 (the round-2
specification), named by security category and by which of the
specification's optimisation corners they use:

| Name                   | Category | CROSS parameter set     | Public key | Secret key | Signature |
|------------------------|----------|-------------------------|-----------:|-----------:|----------:|
| `CROSS-RSDP-128-fast`  | 1        | RSDP, speed (`SPEED`)   | 77 B       | 32 B       | 18,432 B  |
| `CROSS-RSDP-128-small` | 1        | RSDP, size (`SIG_SIZE`) | 77 B       | 32 B       | 12,432 B  |
| `CROSS-RSDP-192-fast`  | 3        | RSDP, speed (`SPEED`)   | 115 B      | 48 B       | 41,406 B  |
| `CROSS-RSDP-192-small` | 3        | RSDP, size (`SIG_SIZE`) | 115 B      | 48 B       | 28,391 B  |
| `CROSS-RSDP-256-fast`  | 5        | RSDP, speed (`SPEED`)   | 153 B      | 64 B       | 74,590 B  |
| `CROSS-RSDP-256-small` | 5        | RSDP, size (`SIG_SIZE`) | 153 B      | 64 B       | 50,818 B  |

"fast" is the specification's speed-optimised corner (built, as upstream
builds it, with `NO_TREES`: no seed tree or Merkle tree); "small" is its
signature-size-optimised corner. The balanced corner and the RSDP(G)
variants are not exposed. Signatures have exactly one length per
parameter set; the secret key is a seed.

## Where the code comes from

`ref/` is the portable reference implementation from the CROSS team's
repository, <https://github.com/CROSS-signature/CROSS-implementation>,
tag `v2.2` (commit `b2a84251c83840e016aaaabc5ca82fafc91ee5ef`,
2025-07-31; archive `CROSS-implementation-v2.2.tar.gz` from
`codeload.github.com/CROSS-signature/CROSS-implementation/tar.gz/refs/tags/v2.2`,
SHA-256 `7e0f17cb8d6e3465e08caba435be95d201157a75d8d63459de7b050cd80112d5`).
It is released under CC0-1.0 (the repository's `LICENSE`; the files say
they are in the public domain). v2.2 implements the same algorithm as the
v2.0 round-2 submission; the difference that matters here is that its
KAT generator draws all randomness from NIST's DRBG, as
`tests/kat/test_kat_cross.c` does, which changed the published KAT
hashes. The AVX2 build (`Optimized_Implementation`) is not used.

Copied from `Reference_Implementation`: `CROSS.c`, `csprng_hash.c`,
`merkle.c`, `pack_unpack.c` and `seedtree.c`, and the headers `CROSS.h`,
`csprng_hash.h`, `fp_arith.h`, `merkle_tree.h`, `pack_unpack.h`,
`parameters.h`, `restr_arith.h` and `seedtree.h`. Not copied: the
reference's Keccak (`fips202.[ch]`, `keccakf1600.[ch]`), its `sha3.h`
wrapper, and the NIST signed-message API (`api.h`, `sign.c`), since the
library calls `CROSS_sign` and `CROSS_verify` directly. The changes, each
made by `vendor_cross.py` and noted in every file's header:

- **SHAKE and the RNG are the library's.** `sha3.h` is replaced by the
  same wrappers over the library's incremental SHAKE128/SHAKE256 (with
  `size_t` lengths where the reference had `unsigned int`), and
  `randombytes()` (`randombytes.h`) calls `pqc_randombytes()`.
- **RNG failures are reported.** `randombytes()` returns nonzero on
  failure, and `CROSS_keygen` and `CROSS_sign` return it (they returned
  `void`); the glue maps it to `PQC_ERROR_RNG_FAILED`.
- **The per-round arrays are on the heap.** `CROSS_sign` and
  `CROSS_verify` kept every array that grows with the number of rounds T
  on the stack: about 1.3 MB when signing with CROSS-RSDP-256-small, more
  than a default Windows thread stack. They now live in one
  `pqc_calloc()` workspace per call (zero-filled, as the `= {0}`
  initialisers were), wiped and freed by `pqc_free()`. An allocation
  failure returns `PQC_ERROR_ALLOC`. The largest array left on the stack
  is the Merkle tree `recompute_root()` rebuilds when verifying
  CROSS-RSDP-256-small, 106 KB.
- **Verification does not assert.** Unless built with `SKIP_ASSERT`,
  `CROSS_verify` called `assert()` on the signature checks, so in any
  build without `NDEBUG` a forged or corrupted signature aborted the
  process instead of being rejected. The three asserts are removed.
- **No variable-length arrays.** Four buffers (`csprng_input` in
  `seedtree.c` and `CROSS.c`) were sized by a `const` variable, which in
  C makes them VLAs; MSVC does not support those. They are sized by the
  same constant expression.

- **Constant-time annotations.** `PQC_CT_DECLASSIFY` marks public the
  values listed under Constant time below, and `RESTR_TO_VAL()` passes its
  shift count through a value barrier. Neither changes the output.

`namespace.h` prefixes every external symbol with the parameter set
(`pqc_cross_rsdp_128_fast_...`). Each `cross_rsdp_*.c` defines the
reference's selection macros (`CATEGORY_1/3/5`, `RSDP`, `SPEED` with
`NO_TREES`, or `SIG_SIZE`) and compiles all of `ref/` as one
translation unit through `cross_level.inc`, which also holds the glue to
the library's signature API; `cross.c` registers the six. The two
`static label_leaves()` functions in `seedtree.c` and `merkle.c` are told
apart there with a macro.

Upstream has one later commit to the reference code, `fc6b7e78cdf7`
(2026-03-23), which makes `crypto_sign_open` reject a signed message
shorter than a signature. It touches only `sign.c`, which is not used
here; the glue rejects any signature whose length is not exactly the
parameter set's.

## How it is checked

- `tests/kat/test_kat_cross` regenerates the official KAT files
  `PQCsignKAT_<pk>_<sig>.rsp` for all six parameter sets (100 vectors
  each from NIST's AES-256 CTR DRBG, as the reference's
  `Additional_Implementations/KAT_Generation/lib/PQCgenKAT_sign.c`
  writes them) and compares their SHA-512 with the hashes the CROSS team
  publishes in `KAT/sha_512_sum_KATs`; the repository has the hashes, not
  the files. It also checks the request file, verifies every signature,
  and checks that a modified signature, message or public key and a
  truncated signature are rejected.
- The six sets are in the ctgrind gate (`tests/ct/ct_gate.txt`): key
  generation and signing are clean under Valgrind with every random byte
  marked secret, built with gcc -O2 and with clang -O2 (see Constant
  time).

## Constant time

With gcc -O2, ctgrind reported six sites per parameter set, none a leak:

- The CSPRNG samplers reject candidates that are out of range
  (`csprng_fz_vec` for e_bar and e_bar', `csprng_fp_vec` for u'). A
  rejected candidate is discarded, and whether a candidate is accepted is
  independent of the values kept, so it reveals only which candidates were
  discarded. The accept bit is marked public with `PQC_CT_DECLASSIFY`.
- `csprng_fp_mat` expands the public matrix V from seed_pk, which is half
  of the public key: seed_pk is marked public where it is derived from the
  secret seed (in key generation and in `expand_sk()` when signing).
- `csprng_fp_vec_chall_1` and `expand_digest_to_fixed_weight` expand the
  two challenges, from H(H(m) || digest_cmt || salt) and from
  digest_chall_2. The salt, digest_cmt and digest_chall_2 are fields of
  the signature, and the verifier recomputes both challenges from them;
  they are marked public where signing produces them.

With clang -O2 there was one more: clang vectorises the loop in
`fp_vec_by_restr_vec_scaled()` and computes `RESTR_TO_VAL()` (a constant
table shifted by eight times a secret exponent) with vector shifts.
Those take constant time on x86, but memcheck requires a vector shift's
count to be defined and reports it. `RESTR_TO_VAL()` now puts the exponent
through `pqc_ct_barrier_u32()` (`core/common/ct_barrier.h`), which keeps
such loops scalar so that ctgrind checks them; the value is the same.

## Updating

`vendor_cross.py` makes every change above; rerunning it on the extracted
v2.2 archive reproduces `ref/` exactly. To move to a new release, download
the tag's archive, check it against the release, update the tag and
commit in the script's docstring and header, rerun it, review the diff,
and update the six hashes in `tests/kat/test_kat_cross.c` from the new
`KAT/sha_512_sum_KATs`.
