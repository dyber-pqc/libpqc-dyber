# ML-DSA (Module-Lattice-Based Digital Signature Algorithm)

**Standard:** FIPS 204
**Type:** Digital Signature
**Mathematical Basis:** Module Learning with Errors (MLWE)
**Status:** NIST Standardized (August 2024)

## Parameter Sets

| Parameter | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|-----------|----------|----------|----------|
| NIST Level | 2 | 3 | 5 |
| n | 256 | 256 | 256 |
| q | 8380417 | 8380417 | 8380417 |
| k | 4 | 6 | 8 |
| l | 4 | 5 | 7 |
| eta | 2 | 4 | 2 |
| tau | 39 | 49 | 60 |
| beta | 78 | 196 | 120 |
| gamma1 | 2^17 | 2^19 | 2^19 |
| gamma2 | (q-1)/88 | (q-1)/32 | (q-1)/32 |
| omega | 80 | 55 | 75 |
| Public Key (bytes) | 1312 | 1952 | 2592 |
| Secret Key (bytes) | 2560 | 4032 | 4896 |
| Signature (bytes) | 2420 | 3309 | 4627 |

## Usage

```c
#include <pqc/pqc.h>

PQC_SIG *sig = pqc_sig_new("ML-DSA-65");
// ... keygen, sign, verify ...
pqc_sig_free(sig);
```

### Context strings, pre-hashing and external mu

All three interfaces of FIPS 204 are available for every parameter set:

| FIPS 204 | libpqc-dyber | Signs |
|----------|--------------|-------|
| ML-DSA (Algorithms 2, 3) | `pqc_sig_sign_ctx` / `pqc_sig_verify_ctx` (`pqc_sig_sign` / `pqc_sig_verify` with an empty context) | `0x00 \|\| len(ctx) \|\| ctx \|\| M` |
| HashML-DSA (Algorithms 4, 5) | `pqc_sig_sign_prehash` / `pqc_sig_verify_prehash`, or `pqc_sig_sign_digest` / `pqc_sig_verify_digest` with PH(M) computed by the caller | `0x01 \|\| len(ctx) \|\| ctx \|\| OID(PH) \|\| PH(M)` |
| External mu (Algorithms 7, 8 from step 7) | `pqc_sig_compute_mu`, then `pqc_sig_sign_mu` / `pqc_sig_verify_mu` | the 64-byte mu |

PH is one of the twelve approved hash functions in `pqc_prehash_t`:
SHA2-224, -256, -384, -512, -512/224, -512/256, SHA3-224, -256, -384,
-512, SHAKE128 (256-bit output) and SHAKE256 (512-bit output). A signature
of one kind does not verify as another, nor under another PH. FIPS 204
recommends pure ML-DSA unless the message must be hashed before it
reaches the signer.

With external mu, `pqc_sig_compute_mu` needs only the public key, so mu
can be computed where the message is and only mu sent to the signer. The
result is an ordinary ML-DSA signature that `pqc_sig_verify_ctx` accepts.
The signer cannot tell whether mu was computed from its own public key.

```c
uint8_t mu[PQC_SIG_MU_BYTES];
pqc_sig_compute_mu(sig, mu, msg, msg_len, ctx, ctx_len, pk);    /* anywhere */
pqc_sig_sign_mu(sig, signature, &sig_len, mu, sizeof mu, sk);   /* signer */
```

All of these are checked against NIST's ACVP vectors
(`tests/kat/mldsa_acvp.txt`: pure, pre-hash and external-mu sigGen and
sigVer, and the internal interface through external mu).

## Security

ML-DSA's security relies on the hardness of finding short vectors in module lattices. The signing process uses a Fiat-Shamir with Aborts paradigm for EUF-CMA security.

## Implementation

Since 0.4.0 the implementation is [mldsa-native](https://github.com/pq-code-package/mldsa-native)
v2.1.0, vendored unmodified in `src/core/sig/mldsa/mldsa-native/` (portable
C only). Its C code is proved memory-safe and free of integer overflow with
CBMC; FIPS 202 and the RNG are the library's own. Signing is hedged, with
FIPS 204 context strings; it is checked against the NIST ACVP vectors
(deterministic and hedged), against OpenSSL 3.5, and, for constant time,
with ctgrind. See [`src/core/sig/mldsa/README.md`](../../src/core/sig/mldsa/README.md)
for the provenance, what the proofs cover and what they do not.

## References

- [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)
- [CRYSTALS-Dilithium specification](https://pq-crystals.org/dilithium/)
- [mldsa-native](https://github.com/pq-code-package/mldsa-native)
