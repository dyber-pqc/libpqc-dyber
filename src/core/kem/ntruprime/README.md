# Streamlined NTRU Prime

sntrup761, sntrup857, sntrup953, sntrup1013 and sntrup1277 are the
Streamlined NTRU Prime parameter sets of the NTRU Prime submission to
NIST's post-quantum project, round 3 (2020-10-07). The submission claims
NIST security categories 2, 3, 4, 4 and 5 for them. NTRU Prime was a
round-3 alternate candidate and was not selected for standardization;
sntrup761 is used in OpenSSH's `sntrup761x25519-sha512` key exchange.
NTRU LPRime (`ntrulpr*`) and sntrup653 are not included.

| Name | p | q | w | Public key | Secret key | Ciphertext | Shared secret |
|------|---|---|---|-----------|-----------|-----------|--------------|
| sntrup761 | 761 | 4591 | 286 | 1158 | 1763 | 1039 | 32 |
| sntrup857 | 857 | 5167 | 322 | 1322 | 1999 | 1184 | 32 |
| sntrup953 | 953 | 6343 | 396 | 1505 | 2254 | 1349 | 32 |
| sntrup1013 | 1013 | 7177 | 448 | 1623 | 2417 | 1455 | 32 |
| sntrup1277 | 1277 | 7879 | 492 | 2067 | 3059 | 1847 | 32 |

## Where the code comes from

`ref/` is the reference implementation from the NTRU Prime team's NIST
round-3 submission package, <https://ntruprime.cr.yp.to/nist.html>:
`ntruprime-20201007.tar.gz`
(<https://ntruprime.cr.yp.to/nist/ntruprime-20201007.tar.gz>, SHA-256
`280e5dad090144446a49cc0e283163b8167a7961f5ccb183817501fcc3b695ce`),
directories `Reference_Implementation/kem/sntrup{761,857,953,1013,1277}`.
The authors are Daniel J. Bernstein, Chitchanok Chuengsatiansup, Tanja
Lange and Christine van Vredendaal.

The package carries no licence file. The same code, exported from
SUPERCOP, was distributed by PQClean as "Public Domain"
(`crypto_kem/sntrup761/clean/LICENSE`, PQClean commit `6cd3167b397e`),
OpenSSH carries its copy as public domain, and the authors' successor
library, libntruprime, is placed in the public domain
(<https://libntruprime.cr.yp.to/license.html>).

The five directories differ only in `api.h`, `paramsmenu.h` and the
`crypto_kem` headers; `vendor_ntruprime.py` checks that. The common files
were copied from `sntrup761` and `subroutines/`, with these changes, each
marked in the file:

- `Encode()`, `Decode()` and `Hash_prefix()` used variable-length arrays,
  which MSVC does not support. They have fixed sizes: `(SNTRUP_P+1)/2` and
  `SNTRUP_P/2` in the recursive encoder and decoder, whose length starts
  at p and halves at each level, and the longest hash input (the public
  key, or Hash3(r) || ciphertext || confirmation) in `Hash_prefix()`.
- `HashConfirm()` marks its `pk` parameter unused; only NTRU LPRime reads
  it, and `-Wextra -Werror` rejects it otherwise.
- `crypto_hash_sha512.h` and `randombytes.h` are replaced by adapters onto
  the library's SHA-512 and `pqc_randombytes()`. The reference's
  `randombytes()` returns nothing and key generation draws a varying
  amount of randomness, so an RNG failure is recorded in a thread-local
  flag, and the glue turns it into `PQC_ERROR_RNG_FAILED` and wipes the
  outputs.
- `api.h` and `paramsmenu.h` in `ref/` are stubs that select the
  per-parameter-set header from `SNTRUP_P`; `crypto_kem.h` declares the
  three entry points; `namespace.h` defines `CRYPTO_NAMESPACE` (which the
  reference already uses) to prefix every external symbol by parameter
  set. The OpenSSL-based `crypto_hash_sha512.c`, the NIST KAT harness and
  the NTRU LPRime-only AES-256-CTR are not vendored.

`sntrup761.c` to `sntrup1277.c` each compile the whole of `ref/` as one
translation unit for one parameter set (`sntrup_level.inc`), check the
reference's sizes against the official `api.h` at compile time, and export
its vtable; `ntruprime.c` registers the five.

## How it is checked

- `tests/kat/test_kat_ntruprime` regenerates the official response files
  `KAT/kem/sntrup{761,857,953,1013,1277}/kat_kem.rsp` from the same
  package (100 vectors each, from NIST's AES-256 CTR DRBG) and compares
  their SHA-256 with the published files'. It also decapsulates every
  vector and checks implicit rejection: a ciphertext modified in the
  rounded polynomial or in the confirmation hash must decapsulate to
  Hash0(Hash3(rho) || c), computed independently from the specification.
- Constant time has not been checked with ctgrind yet, so the family is
  not in `tests/ct/ct_gate.txt`. The reference avoids secret-dependent
  branches and indices except in key generation, which retries until a
  random g is invertible mod 3; that loop reveals how many candidates
  were discarded and nothing about the key that is kept.

## Updating

`vendor_ntruprime.py` makes every change above; rerunning it on the
extracted `ntruprime-20201007` archive reproduces `ref/` exactly. A newer
upstream (SUPERCOP's `crypto_kem/sntrup*/ref`, or libntruprime) is a
different code base: compare it against the KAT hashes in
`tests/kat/test_kat_ntruprime.c` before switching.
