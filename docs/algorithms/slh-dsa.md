# SLH-DSA (Stateless Hash-Based Digital Signature Algorithm)

**Standard:** FIPS 205
**Type:** Digital Signature (Stateless, Hash-Based)
**Mathematical Basis:** Cryptographic hash functions
**Status:** NIST Standardized (August 2024)

## Parameter Sets

| Parameter Set | NIST Level | PK (bytes) | SK (bytes) | Sig (bytes) |
|--------------|-----------|-----------|-----------|------------|
| SLH-DSA-SHA2-128s | 1 | 32 | 64 | 7856 |
| SLH-DSA-SHA2-128f | 1 | 32 | 64 | 17088 |
| SLH-DSA-SHA2-192s | 3 | 48 | 96 | 16224 |
| SLH-DSA-SHA2-192f | 3 | 48 | 96 | 35664 |
| SLH-DSA-SHA2-256s | 5 | 64 | 128 | 29792 |
| SLH-DSA-SHA2-256f | 5 | 64 | 128 | 49856 |
| SLH-DSA-SHAKE-128s | 1 | 32 | 64 | 7856 |
| SLH-DSA-SHAKE-128f | 1 | 32 | 64 | 17088 |
| SLH-DSA-SHAKE-192s | 3 | 48 | 96 | 16224 |
| SLH-DSA-SHAKE-192f | 3 | 48 | 96 | 35664 |
| SLH-DSA-SHAKE-256s | 5 | 64 | 128 | 29792 |
| SLH-DSA-SHAKE-256f | 5 | 64 | 128 | 49856 |

"s" = small (slower signing, smaller signatures), "f" = fast (faster signing, larger signatures)

## Pure and pre-hash signing

| FIPS 205 | libpqc-dyber | Signs |
|----------|--------------|-------|
| SLH-DSA (Algorithms 22, 24) | `pqc_sig_sign_ctx` / `pqc_sig_verify_ctx` (`pqc_sig_sign` / `pqc_sig_verify` with an empty context) | `0x00 \|\| len(ctx) \|\| ctx \|\| M` |
| HashSLH-DSA (Algorithms 23, 25) | `pqc_sig_sign_prehash` / `pqc_sig_verify_prehash`, or `pqc_sig_sign_digest` / `pqc_sig_verify_digest` with PH(M) computed by the caller | `0x01 \|\| len(ctx) \|\| ctx \|\| OID(PH) \|\| PH(M)` |

PH is one of the twelve hash functions in `pqc_prehash_t` (SHA-2, SHA-3,
SHAKE128 with 256-bit and SHAKE256 with 512-bit output). FIPS 205
recommends pure SLH-DSA unless the message must be hashed first. Both are
checked against NIST's ACVP sigGen and sigVer vectors
(`tests/kat/slhdsa_acvp.txt`); the internal interface (`slh_sign_internal`)
is not exposed.

## Security

SLH-DSA's security relies solely on the security of the underlying hash functions. This provides a fundamentally different security assumption from lattice-based schemes, serving as a backup if lattice assumptions are broken.

## References

- [NIST FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)
- [SPHINCS+ specification](https://sphincs.org/)
