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
#include "cmov.h"

/* b = 1 means mov, b = 0 means don't mov*/
void cmov(unsigned char *r, const unsigned char *x, size_t len, unsigned char b)
{
  size_t i;

  b = (~b + 1);
  for(i=0;i<len;i++)
    r[i] ^= b & (x[i] ^ r[i]);
}
