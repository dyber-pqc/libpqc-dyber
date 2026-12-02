/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Four-way FIPS 202 for mldsa-native (MLD_CONFIG_FIPS202X4_CUSTOM_HEADER).
 *
 * mldsa-native batches four Keccak instances for matrix and vector
 * sampling so that a SIMD backend can run them in parallel. The library's
 * Keccak is scalar, so each "x4" call here is four independent calls to
 * the single-instance functions; the outputs are the same as those of
 * mldsa-native's own fips202x4.c. See mldsa_native_fips202.h for how
 * these relate to the CBMC proofs.
 */

#ifndef PQC_MLDSA_NATIVE_FIPS202X4_H
#define PQC_MLDSA_NATIVE_FIPS202X4_H

#include "core/sig/mldsa/mldsa_native_fips202.h"

typedef struct {
    mld_shake128ctx ctx[4];
} mld_shake128x4ctx;

typedef struct {
    mld_shake256ctx ctx[4];
} mld_shake256x4ctx;

static inline void mld_shake128x4_init(mld_shake128x4ctx *state)
{
    unsigned i;
    for (i = 0; i < 4; i++)
        mld_shake128_init(&state->ctx[i]);
}

static inline void mld_shake128x4_absorb_once(mld_shake128x4ctx *state,
                                              const uint8_t *in0,
                                              const uint8_t *in1,
                                              const uint8_t *in2,
                                              const uint8_t *in3, size_t inlen)
{
    const uint8_t *in[4];
    unsigned i;
    in[0] = in0; in[1] = in1; in[2] = in2; in[3] = in3;
    for (i = 0; i < 4; i++) {
        mld_shake128_absorb(&state->ctx[i], in[i], inlen);
        mld_shake128_finalize(&state->ctx[i]);
    }
}

static inline void mld_shake128x4_squeezeblocks(uint8_t *out0, uint8_t *out1,
                                                uint8_t *out2, uint8_t *out3,
                                                size_t nblocks,
                                                mld_shake128x4ctx *state)
{
    mld_shake128_squeeze(out0, nblocks * SHAKE128_RATE, &state->ctx[0]);
    mld_shake128_squeeze(out1, nblocks * SHAKE128_RATE, &state->ctx[1]);
    mld_shake128_squeeze(out2, nblocks * SHAKE128_RATE, &state->ctx[2]);
    mld_shake128_squeeze(out3, nblocks * SHAKE128_RATE, &state->ctx[3]);
}

static inline void mld_shake128x4_release(mld_shake128x4ctx *state)
{
    pqc_memzero(state, sizeof *state);
}

static inline void mld_shake256x4_init(mld_shake256x4ctx *state)
{
    unsigned i;
    for (i = 0; i < 4; i++)
        mld_shake256_init(&state->ctx[i]);
}

static inline void mld_shake256x4_absorb_once(mld_shake256x4ctx *state,
                                              const uint8_t *in0,
                                              const uint8_t *in1,
                                              const uint8_t *in2,
                                              const uint8_t *in3, size_t inlen)
{
    const uint8_t *in[4];
    unsigned i;
    in[0] = in0; in[1] = in1; in[2] = in2; in[3] = in3;
    for (i = 0; i < 4; i++) {
        mld_shake256_absorb(&state->ctx[i], in[i], inlen);
        mld_shake256_finalize(&state->ctx[i]);
    }
}

static inline void mld_shake256x4_squeezeblocks(uint8_t *out0, uint8_t *out1,
                                                uint8_t *out2, uint8_t *out3,
                                                size_t nblocks,
                                                mld_shake256x4ctx *state)
{
    mld_shake256_squeeze(out0, nblocks * SHAKE256_RATE, &state->ctx[0]);
    mld_shake256_squeeze(out1, nblocks * SHAKE256_RATE, &state->ctx[1]);
    mld_shake256_squeeze(out2, nblocks * SHAKE256_RATE, &state->ctx[2]);
    mld_shake256_squeeze(out3, nblocks * SHAKE256_RATE, &state->ctx[3]);
}

static inline void mld_shake256x4_release(mld_shake256x4ctx *state)
{
    pqc_memzero(state, sizeof *state);
}

#endif /* PQC_MLDSA_NATIVE_FIPS202X4_H */
