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
#ifndef CRYPTO_SORT
#define CRYPTO_SORT

#include "params.h"

#include <stddef.h>
#include <stdint.h>

#define crypto_sort_int32 CRYPTO_NAMESPACE(crypto_sort_int32)
void crypto_sort_int32(int32_t *array,size_t n);

#endif
