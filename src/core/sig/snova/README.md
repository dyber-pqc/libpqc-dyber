# SNOVA

SNOVA-24-5-4 and SNOVA-25-8-3 are the SNOVA Round 2 parameter sets
SNOVA_24_5_4 and SNOVA_25_8_3 (q = 16; both NIST security category 1),
in their SSK form. SNOVA-28-17-3 is **not** a SNOVA parameter set; see
below. SNOVA is a candidate in NIST's additional-signatures process and
its parameter sets have changed in every round, so these may not be the
sets that are eventually standardized.

| Name | (v, o, l) | Category | Public key | Secret key | Signature | Official KATs |
|------|-----------|----------|-----------:|-----------:|----------:|---------------|
| SNOVA-24-5-4 | (24, 5, 4) | 1 | 1,016 B | 48 B | 248 B | yes, reproduced |
| SNOVA-25-8-3 | (25, 8, 3) | 1 | 2,320 B | 48 B | 165 B | yes, reproduced |
| SNOVA-28-17-3 | (28, 17, 3) | none (unassessed) | 22,125 B | 48 B | 219 B | none exist |

## Where the code comes from

`ref/` is the reference implementation from the SNOVA team's NIST round 2
submission package, `SNOVA_Round2.zip` in
<https://github.com/PQCLAB-SNOVA/NIST_Submissions> (commit `396499ce7741`;
SHA-256 `9f6bb1b0d4ec869f02d13ad5d1c5274ad3c7d07121fe30e202ab58b9fe361368`),
`Reference_Implementation/src`. Apart from line endings it is identical to
`src/` at commit `13182903755a` ("NIST Round2 version", 2025-02-16) of
<https://github.com/PQCLAB-SNOVA/SNOVA>. It is under the MIT licence
(`ref/LICENSE`, "Copyright (c) 2024 SNOVA TEAM"); the portable AES in
`ref/aes/aes_c.c` is liboqs's adaptation of BearSSL's constant-time
`aes_ct64` by Thomas Pornin, also MIT (`ref/aes/LICENSE` and the file
header). The NIST API header `api.h` (NIST's public-domain notice) is not
vendored.

### Why round 2

No SNOVA release defines all three (v, o, l) this library names:

- **Round 3** (`SNOVA_Round3.zip`, 2026; repository v3.1, the latest)
  replaced the parameter sets with SNOVA_I_S, SNOVA_I_K, SNOVA_I_B and the
  category III and V equivalents. It has none of the three.
- **2.1, 2.2, 2.3** (repository updates between the rounds, 2025-11 to
  2026-04, not NIST submissions) dropped (25, 8, 3). They kept a
  (24, 5, 4) instance, but published only digests of its KAT files, and
  those match none of round 2's four (24, 5, 4) files.
- **Round 2** (`SNOVA_Round2.zip`, 2025-02) defines SNOVA_24_5_4 and
  SNOVA_25_8_3, and its KAT files are published. It is the latest release
  that defines both, so both come from it.
- **Round 1** (`SNOVA_Round1.zip`, 2023) defined (24, 5, 4), (25, 8, 3)
  and (28, 17, **2**).
- **(28, 17, 3)** appears in no release.

### Variant: SSK, AES-CTR

Each round 2 parameter set has four builds: the secret key is either the
48-byte seed pair (SSK, `sk_is_seed=1`) or the expanded key (ESK, tens of
kilobytes), and the public-key seed is expanded with either AES-128-CTR
(the default, `SNOVA_24_5_4`) or SHAKE128 (`SNOVA_24_5_4_SHAKE`). The
public key and signature are the same for SSK and ESK. This is the SSK,
AES-CTR build: the plain name SNOVA_24_5_4 is the AES-CTR one, and SSK
keeps the 48-byte secret key the library already declared. The official
files are `SNOVA_24_5_16_4_SSK/PQCsignKAT_SNOVA_24_5_4_SSK.rsp` and
`SNOVA_25_8_16_3_SSK/PQCsignKAT_SNOVA_25_8_3_SSK.rsp`.

### SNOVA-28-17-3

The name predates this code and has callers, so it still resolves: it is
the round 2 reference code instantiated at (v, o, l) = (28, 17, 3). It
signs and verifies its own signatures, but there is nothing to check it
against, nobody has analysed its security, and the security category it
reports (1) is a placeholder rather than a claim. Do not use it. Because
it cannot reproduce official KATs, the whole SNOVA family stays behind
the experimental gate (`pqc_set_experimental(1)`).

## Changes to the reference

`vendor_snova.py` makes every change; rerunning it on the extracted
`SNOVA_Round2` directory reproduces `ref/` exactly.

- The `__attribute__((aligned(32)))` qualifiers on three arrays are removed:
  MSVC rejects them and the portable code does not depend on them.
- A final newline is added to `snova.c`, which lacked one (clang
  `-Wpedantic`).
- `gf16m_det5()` in `gf16_matrix_inline.h` is compiled only when
  `rank == 5`, its only caller's condition. For the smaller ranks used
  here it was never called, but indexed past the matrix, which CodeQL
  reported as possible buffer overflows.
- `snova_set_zero()` in `ct_functions.c` wipes through `pqc_memzero()`.
  The reference relied on the function being in a separate object file
  so that the compiler could not drop the `memset`; here every file is
  compiled into one translation unit.
- `shake/` (XKCP) is replaced by `shake/snova_shake.h`, which maps the
  `Keccak_Hash*` calls the reference makes (SHAKE256 only) onto the
  library's SHAKE256.
- `aes/` is reduced to `aes/aes_c.c`, the BearSSL bitsliced AES core and
  `aes_ctr()`, and `aes/snova_aes.h`, which builds `AES_128_CTR()` on it
  as the reference's portable path does but with the key schedule on the
  stack. liboqs's key-schedule API, which `exit()`s when `malloc` fails,
  and the AES-NI and ARMv8 versions are not vendored. The library has no
  AES of its own; the key is the public seed.
- `namespace.h` prefixes every external symbol with `pqc_snova_<v>_<o>_<l>_`.

`snova_24_5_4.c`, `snova_25_8_3.c` and `snova_28_17_3.c` each compile all
of `ref/` as one translation unit for one parameter set
(`snova_level.inc`) and export its vtable; `snova.c` registers the three
and checks their sizes against `snova_params.h`. The glue in
`snova_level.inc` does what the reference's `sign.c` and the
`generate_keys_ssk` / `sign_digest_ssk` / `verify_signture` wrappers do,
calling the same reference functions, except that:

- the signature is detached (the reference's `crypto_sign` returns
  signature || message);
- the key structures (about 140 KB for SNOVA-24-5-4, 565 KB for
  SNOVA-28-17-3) and the expanded public key are on the heap;
- verification rejects a signature that is not exactly the signature
  length, and, when n*l*l is odd (SNOVA-25-8-3, SNOVA-28-17-3), one whose
  unused top nibble in the last packed byte is not zero. The reference
  ignores that nibble, so without this check a signature has 16
  encodings;
- the message digest is computed with the library's one-shot SHAKE256,
  which takes a `size_t` length (the reference's `shake256()` takes
  `int`).

`snova_init()`, which fills the GF(16) tables behind an unsynchronised
"first time" flag, runs when the family registers, before any thread can
call keygen, sign or verify.

Stack use (gcc 14, x86-64): verification, the deepest path, needs about
160 KB for SNOVA-24-5-4, 135 KB for SNOVA-25-8-3 and 475 KB for
SNOVA-28-17-3 (`evaluation()` copies the whole public map onto the
stack); signing needs at most 135 KB.

## Side channels

The reference code is not constant time. GF(16) multiplication is a
256-entry table lookup indexed by secret values during signing, and the
Gaussian elimination that solves for the oil variables branches on
secret-dependent pivots. SNOVA is not in the constant-time gate
(`tests/ct/ct_gate.txt`).

## How it is checked

- `tests/kat/test_kat_snova` regenerates the official response files
  `PQCsignKAT_SNOVA_24_5_4_SSK.rsp` and `PQCsignKAT_SNOVA_25_8_3_SSK.rsp`
  (100 vectors each, from NIST's AES-256 CTR DRBG, messages of 33 to
  3,300 bytes) and compares their SHA-256 with the published files' from
  <https://github.com/PQCLAB-SNOVA/SNOVA_KAT> at commit `cdff5dee5c54`
  (CC0). Those files' SHAKE256 digests match that repository's
  `KAT-SHAKE256`. Every signature must verify, and a changed message,
  signature or public key and a truncated signature must be rejected.
  SNOVA-28-17-3 gets the round trip and the rejections only.
- `tests/unit/test_security_audit.c` checks all three for signature
  buffer bounds and truncated-signature rejection, and that SNOVA is
  hidden until experimental algorithms are enabled.

## Updating

To move to a later round, download its package, check it against the
release, update the source, commit and hash in `vendor_snova.py`'s
docstring and the file headers, rerun the script, review the diff, and
update the hashes and file names in `tests/kat/test_kat_snova.c`. A
later round's parameter sets are different, so the algorithm names will
change too.
