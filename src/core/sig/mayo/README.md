# MAYO

MAYO-1, MAYO-2, MAYO-3 and MAYO-5 are the MAYO parameter sets MAYO_1,
MAYO_2, MAYO_3 and MAYO_5 of the round-2 submission to NIST's additional
signatures process (NIST security categories 1, 1, 3 and 5). MAYO is a
candidate, not a standard: a later round can change the parameters and
encodings, and keys and signatures with them.

| Name | n | m | o | k | Public key | Secret key | Signature |
|------|---|---|---|---|-----------|-----------|----------|
| MAYO-1 | 86 | 78 | 8 | 10 | 1,420 B | 24 B | 454 B |
| MAYO-2 | 81 | 64 | 17 | 4 | 4,912 B | 24 B | 186 B |
| MAYO-3 | 118 | 108 | 10 | 11 | 2,986 B | 32 B | 681 B |
| MAYO-5 | 154 | 142 | 12 | 12 | 5,554 B | 40 B | 964 B |

Keys are the compact forms (seed_pk and the upper triangle of P3; the
secret seed). A signature is the encoded s (n * k nibbles) followed by
the salt, and has exactly that length: verification rejects any other.
The message is signed as given; there is no context string.

## Where the code comes from

`ref/` is MAYO-C, the MAYO team's implementation,
<https://github.com/PQCMayo/MAYO-C>, tag `round2` (commit `11ff0f04eb58`,
2025-02-06, "NIST Round 2"; archive
<https://codeload.github.com/PQCMayo/MAYO-C/tar.gz/refs/tags/round2>,
SHA-256 `2aef85a56396ba3d431ca978980316c63edf10317dd9bde1a3cd42f1106a083a`).
It is the only tag in the repository and the code submitted for round 2.
Upstream's `main` has since gained an untagged "NIST Round 3" commit; it is
not used here.

MAYO-C is licensed under Apache-2.0 (`ref/LICENSE`, `ref/NOTICE`); its
AES code is from BearSSL via PQClean (MIT). So `ref/` is under those
licences, not the library's "Apache-2.0 OR MIT": `ref/LICENSE` and
`ref/NOTICE` have to stay with it. The vendored files keep their SPDX
lines and say in their header that they were modified.

Only the portable C code is used: `include/mayo.h` and `mem.h`,
`src/{mayo,arithmetic}.c`, `src/{arithmetic,simple_arithmetic}.h`,
`src/generic/{arithmetic_fixed,echelon_form,generic_arithmetic}.h`, and
`src/common/{mem.c,aes_c.c,aes_ctr.h}`. The AVX2 and NEON back ends,
upstream's SHAKE, its RNGs and the NIST API wrappers are left out. The
files were copied with these changes, each made by `vendor_mayo.py`:

- Local headers are included with quotes instead of angle brackets, so
  the copy finds its own `mem.h`, `fips202.h` and `randombytes.h` and not
  another header of the same name on the include path.
- `fips202.h` and `randombytes.h` are adapters onto the library's
  SHAKE256 and `pqc_randombytes()`; `mayo_secure_clear()` and
  `mayo_secure_free()` in `mem.c` zeroize with `pqc_memzero()`.
- AES-128-CTR (the PRF that expands the public seed into P1 and P2) keeps
  upstream's constant-time BearSSL core and CTR mode, but `AES_128_CTR`
  expands the key schedule into a stack array. Upstream malloc'd it and
  called `exit()` if that failed. The ECB mode, AES-192/256 and the
  context API, which MAYO does not use, are dropped.
- The expanded keys move from the stack to the heap: the secret key
  (`sk_t`) in signing, P1 and P2 in key generation and the expanded public
  key in verification. For MAYO-5 each is about 850 KB, which does not fit
  in a 1 MB Windows thread stack alongside everything else. Each function
  returns `MAYO_ERR` if the allocation fails and frees (signing: zeroizes
  and frees) the buffer on every path.
- Upstream's `ENABLE_CT_TESTING` annotations become `PQC_CT_DECLASSIFY()`
  (`core/common/ct_check.h`): the public seed seed_pk, the salt, and
  whether a signing attempt has to be repeated. These are upstream's own
  annotations; none is added.
- Four fixes made upstream after the tag are backported. None changes
  any output for a valid input; the KATs are the same.
  - `412cb8a` (#14): in the echelon-form routine, `below_pivot` compared
    a secret row index with `>`, which a compiler may turn into a branch
    (GCC did on RV32). It is now a mask from `ct_compare_8()`.
  - `4b7cd94` (#9): the matrix A in signing is zero-initialized. Back
    substitution reads A eight rows at a time and, when m is not a
    multiple of 8 (MAYO-1, -3 and -5), also reads padding rows past row m
    that nothing writes. What it computes from them lands only in rows
    that are not read again, so the signature is the same, but the reads
    were of uninitialized memory, which MemorySanitizer reports.
  - `64e15c6` (#10): if none of the 256 signing attempts finds a solution,
    signing fails instead of emitting a signature built from the last,
    unsolved attempt.
  - `fa1a5fb`: key generation also zeroizes S (which holds the encoded
    oil space), and `mayo_sign()` initializes `siglen`, which it reads on
    its error path.
- `namespace.h` prefixes the symbols `mayo.h` does not already prefix by
  parameter set.

`mayo1.c`, `mayo2.c`, `mayo3.c` and `mayo5.c` each compile the whole of
`ref/` as one translation unit for one parameter set (`mayo_level.inc`,
with the parameters fixed at compile time through `MAYO_VARIANT`) and
export its vtable; `mayo.c` registers the four. `mayo_level.inc` defines
`HAVE_STACKEFFICIENT`, upstream's option (used by liboqs) that computes P*S
in verification one column of S at a time: 177 KB of accumulators for
MAYO-5 instead of 2.1 MB, with the same result.

Peak stack use is then about 190 KB in signing and 330 KB in verification
for MAYO-5, and less for the other sets (gcc -O2 `-fstack-usage`: the
largest frames are `mayo_sign_signature` at 170 KB and the inlined P*S and
S*P*S of verification at 310 KB).

## How it is checked

- `tests/kat/test_kat_mayo` regenerates the official response files
  `KAT/PQCsignKAT_{24_MAYO_1,24_MAYO_2,32_MAYO_3,40_MAYO_5}.rsp` (100
  vectors each, from NIST's AES-256 CTR DRBG, as upstream's
  `apps/PQCgenKAT_sign.c` does) and compares their SHA-256 with the
  published files'. It verifies every vector's signature through the
  library API, and checks that it is rejected with a bit of s changed, a
  bit of the salt changed, and the message changed.
- `tests/unit/test_sig_all` signs and verifies, and checks rejection of a
  changed message, signature or public key and of a truncated signature.
- `tests/ct/test_ct` runs key generation and signing under Valgrind with
  every random byte marked secret (ctgrind); MAYO is in the CI gate,
  `tests/ct/ct_gate.txt`. All four sets are clean. As a control, removing
  the declassification of the signing-retry decision is flagged in
  `sample_solution`.

## Updating

`vendor_mayo.py` makes every change above; rerunning it on the extracted
`round2` archive reproduces `ref/` exactly. To move to a new release,
download the tag's archive, check it against the release, update the tag,
commit and hash in the script's docstring and in the file header it
writes, rerun it (every edit is anchored and fails loudly if upstream
changed the code it applies to), review the diff, and update the four
hashes in `tests/kat/test_kat_mayo.c` from the new `KAT/*.rsp` files.
