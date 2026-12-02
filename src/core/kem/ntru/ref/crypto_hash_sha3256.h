/*
 * Vendored from the NTRU round 3 reference implementation
 * (NIST-PQ-Submission-NTRU-20201016, Reference_Implementation;
 * identical to https://github.com/jschanck/ntru commit 6d1f44f53670),
 * released under CC0 1.0. Changes for libpqc-dyber: poly_Rq_mul
 * multiplies in uint32_t (the uint16_t operands promoted to int
 * overflowed), kem.c returns an error if the RNG fails, two
 * prototypes carry the same array bounds as their definitions, and
 * SHA3-256 and the RNG come from the library (fips202.h, rng.h).
 * See src/core/kem/ntru/README.md.
 */
#ifndef CRYPTO_HASH_SHA3256
#define CRYPTO_HASH_SHA3256

#include "fips202.h"

#define crypto_hash_sha3256 sha3_256
#define crypto_hash_sha3512 sha3_512
#define crypto_hash_shake256 shake256

#endif
