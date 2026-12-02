/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * BIKE internal interface.
 */

#ifndef PQC_BIKE_H
#define PQC_BIKE_H

#include <stddef.h>
#include <stdint.h>
#include "bike_params.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/* GF(2)[x] / (x^r - 1) polynomial arithmetic (gf2x.c)                */
/* ------------------------------------------------------------------ */

/* o = a XOR b (addition in GF(2)) */
void bike_gf2x_add(uint64_t *o, const uint64_t *a, const uint64_t *b,
                    uint32_t r_words);

/* o = a * b mod (x^r - 1) */
void bike_gf2x_mul(uint64_t *o, const uint64_t *a, const uint64_t *b,
                    uint32_t r);

/* o = a^{-1} mod (x^r - 1), constant time; a must have odd weight.
 * Returns 0, or -1 if memory allocation fails. */
int  bike_gf2x_inv(uint64_t *o, const uint64_t *a, uint32_t r);

/* Reduce mod (x^r - 1): clear bits >= r and fold */
void bike_gf2x_mod(uint64_t *a, uint32_t r);

/* ------------------------------------------------------------------ */
/* Bit-flipping decoder (decode.c)                                      */
/* ------------------------------------------------------------------ */

/* Black-Gray-Flip decoder (BIKE specification, Algorithm 3), constant
 * time. Computes the syndrome s = c0 * h0 and decodes it with the secret
 * key (h0, h1), writing the error vector halves to e0, e1 (r bits each).
 *
 * *ok_mask is set to all ones if the decoded error explains the syndrome
 * and to 0 if not. That outcome is secret: combine the mask with data,
 * never branch on it. It is kept apart from the return value, which is
 * public, so that a compiler cannot turn a test of the return value into
 * a branch on the decoding outcome.
 *
 * Returns 0, or -1 if memory allocation fails. */
int bike_decode_ct(uint64_t *e0, uint64_t *e1, uint64_t *ok_mask,
                   const uint64_t *c0,
                   const uint64_t *h0, const uint64_t *h1,
                   const bike_params_t *params);

/* ------------------------------------------------------------------ */
/* Sampling (sampling.c)                                                */
/* ------------------------------------------------------------------ */

/* KeyGen: h0, h1 of weight w/2 from SHAKE256(seed), Algorithm 3 twice on
 * one stream. Constant time. */
void bike_sample_keys(uint64_t *h0, uint64_t *h1, const uint8_t seed[32],
                      const bike_params_t *params);

/* H(m): an error vector of weight t, split into (e0, e1). Constant time. */
void bike_sample_error(uint64_t *e0, uint64_t *e1, const uint8_t m[32],
                       const bike_params_t *params);

/* ------------------------------------------------------------------ */
/* Core KEM operations                                                  */
/* ------------------------------------------------------------------ */

int  bike_keygen_internal(uint8_t *pk, uint8_t *sk,
                          const bike_params_t *params);
int  bike_encaps_internal(uint8_t *ct, uint8_t *ss,
                          const uint8_t *pk,
                          const bike_params_t *params);
int  bike_decaps_internal(uint8_t *ss, const uint8_t *ct,
                          const uint8_t *sk,
                          const bike_params_t *params);

#ifdef __cplusplus
}
#endif

#endif /* PQC_BIKE_H */
