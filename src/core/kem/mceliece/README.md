# Classic McEliece

Classic-McEliece-348864, -460896, -6688128, -6960119 and -8192128 are the
round-4 parameter sets mceliece348864, mceliece460896, mceliece6688128,
mceliece6960119 and mceliece8192128 (NIST security categories 1, 3, 5, 5
and 5). These are the variants without the "f" suffix; the "f" variants use a
different, faster key-generation algorithm with its own KATs, and are not
included. NIST has not standardized Classic McEliece; it is going through
ISO standardization, and if that changes the encodings this code will
follow it.

| Set              | Public key | Secret key | Ciphertext | Shared secret |
|------------------|-----------:|-----------:|-----------:|--------------:|
| mceliece348864   |    261,120 |      6,492 |         96 |            32 |
| mceliece460896   |    524,160 |     13,608 |        156 |            32 |
| mceliece6688128  |  1,044,992 |     13,932 |        208 |            32 |
| mceliece6960119  |  1,047,319 |     13,948 |        194 |            32 |
| mceliece8192128  |  1,357,824 |     14,120 |        208 |            32 |

## Where the code comes from

`ref/` is the reference implementation from the round-4 NIST submission
package, <https://classic.mceliece.org/nist/mceliece-20221023.tar.gz>
(2022-10-23; SHA-256
`0428f1c9aeb3472ab580f21693d7fa26ccc92f29beee40a78cc88dab79dfb7a3`),
directory `Reference_Implementation/kem/<set>`. The project has no source
repository with tags; this archive, linked from
<https://classic.mceliece.org/nist.html>, is the release. The official
software is in the public domain
(<https://classic.mceliece.org/impl.html>). Each parameter set has its own
directory, `ref/<set>/`, because the sets differ in more than their
parameters (`benes.c`, `gf.c`, `util.c`, and for some sets `encrypt.c`,
`operations.c` and `pk_gen.c`). The `subroutines/` headers are copied
into each directory alongside the rest.

The files were copied with these changes, each marked in the file header:

- **Key generation keeps its large buffers on the heap.** The reference
  declares the systematic-form matrix in `pk_gen()` on the stack (1.7 MB
  for mceliece8192128), with another 0.2 MB of buffers in
  `crypto_kem_keypair()`, `pk_gen()` and `controlbitsfrompermutation()`,
  the last two as variable-length arrays. Windows gives a thread 1 MB of
  stack, and MSVC has no VLAs. `crypto_kem_keypair()` now allocates one
  `struct keygen_ws` holding all of them, passes the pieces to `pk_gen()`
  and `controlbitsfrompermutation()` as extra arguments, and wipes and
  frees it before returning. It returns -3 if the allocation fails. The
  computation is unchanged. Decapsulation still uses about 50 KB of stack
  at most, and encapsulation less.
- **An RNG failure is returned.** The reference ignores `randombytes()`'s
  result. Key generation now returns -2 if it fails, and so does
  encapsulation, through `gen_e()` and `encrypt()`, which now return
  `int`. `gen_e()` samples by rejection, so with a failing RNG it would
  otherwise loop forever on the same buffer.
- **No signed overflow in the control-bit computation.** `cbrecursion()`
  in `controlbits.c` packs two 16-bit values as `(id << 16) + value` and
  shifts the result left by 16 or 20 to drop `id`, and `int32_MINMAX` in
  `int32_sort.h` computes `b - a`; both overflow `int32_t`, which is
  undefined behaviour, and UndefinedBehaviorSanitizer stops on the first
  shift. The eight shifts and the subtraction are now done in `uint32_t`
  and converted back, which gives the same bits on every two's-complement
  target.
- **Value barriers where clang branched.** Built with clang -O2, key
  generation had secret-dependent branches that the source does not:
  clang turned `gf_mul()`'s multiplications by single bits of a secret
  operand, the row-reduction masks in `pk_gen()` and the control-bit masks
  in `layer()` (`controlbits.c`) into conditional branches. ctgrind
  (`tests/ct`) found them; gcc 13 -O2 had compiled the same code without
  branches. Each bit or mask now goes through `pqc_ct_barrier_u32()`
  (`core/common/ct_barrier.h`), an empty `asm` that hides from the
  compiler that the value is 0/1 or 0/all-ones. The values are unchanged.
- `crypto_hash.h`, `randombytes.h` and `crypto_declassify.h` are replaced
  by adapters onto the library's SHAKE256, `pqc_randombytes()` and
  `PQC_CT_DECLASSIFY` (see `core/common/ct_check.h`); `crypto_kem.h`
  prefixes the three KEM entry points.
- `ref/namespace.h` defines the reference's own `CRYPTO_NAMESPACE` hook,
  through which every external symbol is declared, to prefix it by
  parameter set (`pqc_mceliece348864_...`).

Not copied: `nist/` (the KAT generator and NIST's DRBG), the
supercop-generated `crypto_kem_<set>.h`, and the build scripts.

`mceliece348864.c` ... `mceliece8192128.c` each compile one parameter set
as a single translation unit (`mceliece_begin.inc`, the reference
sources, `mceliece_end.inc`) and export its vtable; `mceliece.c`
registers the five. Two names collide when the files share a translation
unit -- `benes.c` and `controlbits.c` both define a static `layer()` in
mceliece348864, and `controlbits.c` leaves the macros `A`, `B` and `q`
defined -- and the per-set files handle both without changing the
reference. They also turn off `-Wunused-function`, `-Wunused-parameter`
and `-Wsign-compare` for the reference code, as its own build does, and
`-Wshadow`, which its build does not enable.

The return codes map to the library's as follows. Key generation: -3 is
`PQC_ERROR_ALLOC`, -2 `PQC_ERROR_RNG_FAILED`. Encapsulation: -2 is
`PQC_ERROR_RNG_FAILED`; for mceliece6960119, whose public-key rows and
ciphertext are not whole bytes, a public key with a nonzero padding bit is
refused with `PQC_ERROR_INVALID_KEY`, as the specification requires.
Decapsulation always returns `PQC_OK`, with the implicit-rejection secret
for a ciphertext that does not decode, except that mceliece6960119 refuses
a ciphertext with a nonzero padding bit (`PQC_ERROR_DECAPSULATION_FAILED`;
the check reads only the public ciphertext).

Key generation is slow: it retries until the random matrix has systematic
form (about 3.4 attempts on average), each a Gaussian elimination of an
(mt x n) binary matrix. On one core of a recent x86-64 machine (MSVC,
Release), the 10 official KAT vectors take about 1 s for mceliece348864,
3 s for mceliece460896, 9 s for mceliece6688128, 23 s for
mceliece6960119 and 7 s for mceliece8192128; almost all of that is key
generation. Encapsulation and decapsulation take milliseconds. An
unoptimized build is far slower: with MSVC Debug, three key generations
per set took 227 s in all, against 5.1 s in Release (the number of
retries is random, so this varies from run to run).

## How it is checked

- `tests/kat/test_kat_mceliece` (registered with CTest once per
  parameter set, `test_kat_mceliece_<set>`) regenerates the official
  response files
  `KAT/kem/<set>/kat_kem.rsp` (all 10 vectors each, from NIST's AES-256
  CTR DRBG) and compares their SHA-256 with the published files' from
  <https://classic.mceliece.org/nist/mceliece-kat-20221023.tar.gz>
  (SHA-256
  `e63963668d05b78c37bf33994579a12e5792ca086d8d7f2a65df1abc3739dbc3`).
  It also checks implicit rejection for modified ciphertexts against
  K = SHAKE256(0 || s || C) computed from the specification, and
  mceliece6960119's padding checks.
- `tests/unit/test_kem_all.c` round-trips and tamper-tests every set.
- All five sets are in the ctgrind gate (`tests/ct/ct_gate.txt`): key
  generation, encapsulation and decapsulation (valid and modified
  ciphertext) under Valgrind with every random byte marked secret, built
  with gcc -O2 and with clang -O2. The reference's own `crypto_declassify`
  calls, now `PQC_CT_DECLASSIFY`, are the only values marked public:
  whether key generation's matrix is in systematic form (else it
  retries), the self-check of the control bits, and in encapsulation
  whether each candidate error position is in range and new (rejection
  sampling). Key generation is
  the slow part: up to about six minutes for mceliece8192128 under
  Valgrind.

## Updating

`vendor_mceliece.py` makes every change above; rerunning it on the
extracted `mceliece-20221023` archive reproduces `ref/` exactly. To move
to a new release, download the archive and its KAT archive, check them
against the release, update the URL and hash in the script's header
comment, rerun it, review the diff, and update the five hashes in
`tests/kat/test_kat_mceliece.c` from the new `kat_kem.rsp` files.
