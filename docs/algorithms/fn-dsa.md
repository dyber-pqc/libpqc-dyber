# FN-DSA (Fast-Fourier Lattice-Based Compact Signatures over NTRU)

**Standard:** Falcon round 3 (specification v1.2); FIPS 206 is a draft
**Type:** Digital Signature
**Mathematical Basis:** NTRU Lattices, Hash-Then-Sign
**Status:** Selected by NIST; FIPS 206 not yet final
**Also known as:** Falcon

FN-DSA-512 and FN-DSA-1024 implement Falcon-512 and Falcon-1024 from round
3 of the NIST process, using the round 3 reference implementation, and
reproduce the official round 3 known-answer tests. They will follow FIPS
206, with new keys and signatures, when it is final. See
[`src/core/sig/fndsa/README.md`](../../src/core/sig/fndsa/README.md).

## Parameter Sets

| Parameter | FN-DSA-512 | FN-DSA-1024 |
|-----------|-----------|------------|
| NIST Level | 1 | 5 |
| n | 512 | 1024 |
| sigma | 165.736... | 168.388... |
| sigmin | 1.277... | 1.298... |
| Public Key (bytes) | 897 | 1793 |
| Secret Key (bytes) | 1281 | 2305 |
| Signature (bytes) | at most 752, typically about 655 | at most 1462, typically about 1270 |

Signatures are detached, in the Falcon compressed format: a header byte
(0x30 + log2 n), a 40-byte nonce and the compressed s2.

## Key Characteristics

- **Compact signatures** — significantly smaller than ML-DSA
- **Complex signing** — requires FFT-based Gaussian sampling
- **Ideal for certificates** — especially root/intermediate CAs
- **Floating point** — the implementation emulates IEEE-754 binary64 with
  integer operations, so results do not depend on the compiler or FPU
- **Not in the constant-time gate** — key generation and the Gaussian
  sampler loop by rejection on secret values

## References

- [NIST FIPS 206 Draft](https://csrc.nist.gov/pubs/fips/206/ipd)
- [Falcon specification](https://falcon-sign.info/)
