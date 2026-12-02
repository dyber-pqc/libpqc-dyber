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
#ifndef OWCPA_H
#define OWCPA_H

#include "params.h"
#include "poly.h"

#define owcpa_samplemsg CRYPTO_NAMESPACE(owcpa_samplemsg)
void owcpa_samplemsg(unsigned char msg[NTRU_OWCPA_MSGBYTES],
                     const unsigned char seed[NTRU_SEEDBYTES]);

#define owcpa_keypair CRYPTO_NAMESPACE(owcpa_keypair)
void owcpa_keypair(unsigned char *pk,
                   unsigned char *sk,
                   const unsigned char seed[NTRU_SAMPLE_FG_BYTES]);

#define owcpa_enc CRYPTO_NAMESPACE(owcpa_enc)
void owcpa_enc(unsigned char *c,
               const poly *r,
               const poly *m,
               const unsigned char *pk);

#define owcpa_dec CRYPTO_NAMESPACE(owcpa_dec)
int owcpa_dec(unsigned char *rm,
              const unsigned char *ciphertext,
              const unsigned char *secretkey);
#endif
