# FN-DSA

FN-DSA-512 and FN-DSA-1024 are Falcon-512 and Falcon-1024 as submitted to
round 3 of the NIST process, NIST security categories 1 and 5. NIST selected Falcon for standardization as FN-DSA;
FIPS 206 is still a draft and has no final test vectors, so this is the
round 3 algorithm, and the keys and signatures will change to follow
FIPS 206 when it is final. The names stay FN-DSA-512 and FN-DSA-1024.

## Where the code comes from

`ref/` is the round 3 reference implementation, from `falcon-round3.zip`
on <https://falcon-sign.info/> (the round 3 submission package, files
dated 2020-10-06; SHA-256
`d625407dbda9e5835f610aaeba1147e029988a6610e0107dfd292033138e1d47`).
It is under the MIT licence (Copyright (c) 2017-2019 Falcon Project,
reproduced in each file). The files are
`Reference_Implementation/falcon512/falcon512int` (which is identical to
`falcon1024int`; the degree is a run-time argument), copied with these
changes, each marked in the file header:

- `FALCON_PREFIX` in `inner.h` is `pqc_fndsa` instead of `falcon_inner`,
  so every global symbol is `pqc_fndsa_*`. This is the reference's own
  namespacing mechanism (the `Zf()` macro). One copy serves both
  parameter sets, so nothing else needs a prefix.
- `shake.c` is dropped, and `inner.h` maps the reference's
  `inner_shake256_*` interface onto the library's incremental SHAKE256
  (`core/common/hash/sha3.h`): inject = absorb, flip = finalize,
  extract = squeeze.
- `nist.c` and `api.h`, the NIST API wrapper, are replaced by `fndsa.c`
  (below).
- `fpr.h`: `fpr_floor()`'s final mask goes through `fpr_value_barrier()`,
  so gcc -O2 cannot compile it into a branch on secret data (see Constant
  time). The output is unchanged; the KATs still reproduce.

The later `Falcon-impl-20211101.zip` differs from the round 3 code only
in `falcon.c`, the high-level API, which neither package's NIST wrapper
uses.

### Floating point

Falcon's key generation and signing use floating-point arithmetic, and
the signatures depend on every bit of it. Falcon's C code has two
backends, selected in the package's `Extra/c` tree with `FALCON_FPNATIVE`
or `FALCON_FPEMU`: native `double` (also the `fpu` and `avx2` optimised
implementations), which needs strict IEEE-754 binary64 with
round-to-nearest and no extended precision, and an integer-only
emulation of binary64. The `int` reference implementation vendored here
is the emulated one (`FALCON_FPEMU`): `fpr` is a `uint64_t` and every operation is
integer code, so the results do not depend on the compiler, its
floating-point options (`/fp:fast`, `-ffast-math`, FMA contraction), or
the x87 FPU. With it the official KATs reproduce unchanged under MSVC,
gcc and clang. The emulation is slower than hardware floating point
but does not depend on the CPU's division and square-root timing, which
is variable on some CPUs.

## The glue: `fndsa.c`

`fndsa.c` takes the place of `nist.c` and makes the same calls in the
same order, including every call to the RNG (48 bytes for the key
generation seed; 40 bytes of nonce, then a 48-byte seed, per signature),
so the KAT files can be regenerated through the library API. It differs
in the following ways:

- **Detached signatures**, in the Falcon specification's compressed
  format: `0x30 + logn | nonce (40 bytes) | compressed s2`. This is also
  the format of PQClean's and liboqs's Falcon. `nist.c` produces the NIST
  signed message `len (2 bytes) | nonce | message | 0x20 + logn | s2`
  instead; the nonce and s2 are the same.
- **Maximum signature size** 752 bytes (FN-DSA-512) and 1462 bytes
  (FN-DSA-1024), `FALCON_SIG_COMPRESSED_MAXSIZE` from the Falcon API.
  `nist.c`'s buffer allows 647 and 1287 bytes of s2. The specification's
  padded sizes, 666 and 1280 bytes, would not do: one official
  FN-DSA-1024 KAT signature is 1282 bytes long. Signatures are typically
  about 655 and 1270 bytes.
- **Strict verification.** A signature must have the right header byte,
  and s2 must use every byte after the nonce: trailing data, padding and
  non-zero padding bits are rejected. A public key must have the right
  header and every coefficient below q.
- **Temporary buffers on the heap** (about 84 KB for signing), cleared
  with `pqc_memzero()` before they are freed. `nist.c` uses the stack.
  Verification needs about 8 KB, on the stack.

Keys are the reference's encodings: public key `0x00 + logn | h` (14
bits per coefficient), secret key `0x50 + logn | f | g | F`.

## How it is checked

- `tests/kat/test_kat_fndsa` regenerates the official response files
  `KAT/falcon512-KAT.rsp` and `KAT/falcon1024-KAT.rsp` from the same
  package (100 vectors each, NIST's AES-256 CTR DRBG) and compares their
  SHA-256 with the published files':

  | File | SHA-256 |
  |------|---------|
  | `falcon512-KAT.rsp` | `dd75c946fdedef4ec46a2bee7e10c65c9126f1a839b9ced6921fd45f7354b5cd` |
  | `falcon1024-KAT.rsp` | `036a0bf5260573cec44977284dfef756cd1143db9961b981bd1fb55828acb20d` |

  It also verifies every signature and checks that a changed nonce, s2 or
  message and a truncated signature are rejected. On an x86-64 laptop with
  MSVC it takes 1.8 s (FN-DSA-512) and 5.3 s (FN-DSA-1024) in a Release
  build, 6.2 s and 14.8 s in a Debug build.
- `tests/unit/test_fndsa_quick` checks sizes, header bytes and the
  encoding rules above, fast enough for every sanitizer.

## Constant time

FN-DSA is not in the ctgrind gate (`tests/ct/ct_gate.txt`). Run under
`tests/ct/run_ctgrind.py` (gcc 14, -O2, x86-64), each parameter set
reports the same 28 sites, none of them a leak of secret data:

- 17 are rejection loops on secret values, which the algorithm defines
  and the reference treats as public: key generation retries until f and
  g are short, invertible and solve the NTRU equation
  (`poly_small_mkgauss`, `pqc_fndsa_keygen`, `pqc_fndsa_compute_public`,
  `solve_NTRU*`, `poly_big_to_small`), and signing retries a Gaussian
  sample until it is accepted (`pqc_fndsa_sampler`, `BerExp`) and the
  whole signature until it is short enough (`do_sign_dyn`). They reveal
  how many candidates were discarded.
- 7 are on values that are public but come from the RNG, which `test_ct`
  marks secret: the nonce (`hash_to_point_vartime`), s2 while it is
  encoded into the signature (`comp_encode`) and the public key
  (`modq_encode`).
- 4 are validity checks on the secret key that every valid key passes
  (`trim_i8_encode`, `trim_i8_decode`, `complete_private`).
One more site, a real leak, is fixed. `fpr_floor()` is branch-free in
the reference source, but gcc -O2 compiled its final mask into a
conditional jump; inlined into the Gaussian sampler, it branched once per
sample on whether the secret centre's absolute value is below 0.5.
`vendor_fndsa.py` now routes that mask through `fpr_value_barrier()` (an
empty `asm` that hides the value from the optimiser; a volatile round trip
on other compilers), and the site no longer appears. The 28 remaining
sites need declassification annotations, or a reasoned exception list,
before FN-DSA can join the gate.

## Updating

`vendor_fndsa.py` makes every change above; rerunning it on the extracted
`falcon-round3.zip` reproduces `ref/` exactly. When FIPS 206 is final,
the code and the KAT hashes in `tests/kat/test_kat_fndsa.c` will need to
move to the standard's reference implementation and vectors.
