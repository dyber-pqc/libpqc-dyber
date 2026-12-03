/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Four-way FIPS 202 for mlkem-native (MLK_CONFIG_FIPS202X4_CUSTOM_HEADER).
 *
 * mlkem-native batches four Keccak instances for matrix and noise
 * sampling so that a SIMD backend can run them in parallel. The library's
 * Keccak is scalar, so each "x4" call here is four independent calls to
 * the single-instance functions; the outputs are the same as those of
 * mlkem-native's own fips202x4.c. See mlkem_native_fips202.h for how
 * these relate to the CBMC proofs.
 */

#ifndef PQC_MLKEM_NATIVE_FIPS202X4_H
#define PQC_MLKEM_NATIVE_FIPS202X4_H

#include "core/kem/mlkem/mlkem_native_fips202.h"

typedef struct {
    mlk_shake128ctx ctx[4];
} mlk_shake128x4ctx;

static inline void mlk_shake128x4_init(mlk_shake128x4ctx *state)
{
    unsigned i;
    for (i = 0; i < 4; i++)
        mlk_shake128_init(&state->ctx[i]);
}

static inline void mlk_shake128x4_absorb_once(mlk_shake128x4ctx *state,
                                              const uint8_t *in0,
                                              const uint8_t *in1,
                                              const uint8_t *in2,
                                              const uint8_t *in3, size_t inlen)
{
    mlk_shake128_absorb_once(&state->ctx[0], in0, inlen);
    mlk_shake128_absorb_once(&state->ctx[1], in1, inlen);
    mlk_shake128_absorb_once(&state->ctx[2], in2, inlen);
    mlk_shake128_absorb_once(&state->ctx[3], in3, inlen);
}

static inline void mlk_shake128x4_squeezeblocks(uint8_t *out0, uint8_t *out1,
                                                uint8_t *out2, uint8_t *out3,
                                                size_t nblocks,
                                                mlk_shake128x4ctx *state)
{
    mlk_shake128_squeezeblocks(out0, nblocks, &state->ctx[0]);
    mlk_shake128_squeezeblocks(out1, nblocks, &state->ctx[1]);
    mlk_shake128_squeezeblocks(out2, nblocks, &state->ctx[2]);
    mlk_shake128_squeezeblocks(out3, nblocks, &state->ctx[3]);
}

static inline void mlk_shake128x4_release(mlk_shake128x4ctx *state)
{
    pqc_memzero(state, sizeof *state);
}

static inline void mlk_shake256x4(uint8_t *out0, uint8_t *out1, uint8_t *out2,
                                  uint8_t *out3, size_t outlen,
                                  const uint8_t *in0, const uint8_t *in1,
                                  const uint8_t *in2, const uint8_t *in3,
                                  size_t inlen)
{
    pqc_shake256(out0, outlen, in0, inlen);
    pqc_shake256(out1, outlen, in1, inlen);
    pqc_shake256(out2, outlen, in2, inlen);
    pqc_shake256(out3, outlen, in3, inlen);
}

#endif /* PQC_MLKEM_NATIVE_FIPS202X4_H */
