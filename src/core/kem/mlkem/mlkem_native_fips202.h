/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * FIPS 202 for mlkem-native (MLK_CONFIG_FIPS202_CUSTOM_HEADER): the
 * interface mlkem-native's FIPS202.md specifies, over the library's
 * SHA-3 / SHAKE (core/common/hash/sha3.h).
 *
 * mlkem-native's CBMC proofs treat these functions through their
 * contracts in mlkem/src/fips202/fips202.h: inputs and outputs do not
 * alias, and each call writes only its output and its context. The
 * functions below keep to that: every output is written by a single call
 * into the library's Keccak, and nothing else is touched. The proofs do
 * not cover this file or the library's Keccak; test_hash checks the
 * latter against the FIPS 202 vectors.
 */

#ifndef PQC_MLKEM_NATIVE_FIPS202_H
#define PQC_MLKEM_NATIVE_FIPS202_H

#include <stddef.h>
#include <stdint.h>

#include "pqc/common.h"
#include "core/common/hash/sha3.h"

#define SHAKE128_RATE 168
#define SHAKE256_RATE 136
#define SHA3_256_RATE 136
#define SHA3_384_RATE 104
#define SHA3_512_RATE 72
#define SHA3_256_HASHBYTES 32
#define SHA3_512_HASHBYTES 64

/* An incremental SHAKE128 context; mlkem-native absorbs once and then
 * squeezes whole blocks. */
typedef struct {
    pqc_shake128_ctx ctx;
} mlk_shake128ctx;

static inline void mlk_shake128_init(mlk_shake128ctx *state)
{
    pqc_shake128_init(&state->ctx);
}

static inline void mlk_shake128_absorb_once(mlk_shake128ctx *state,
                                            const uint8_t *input, size_t inlen)
{
    pqc_shake128_absorb(&state->ctx, input, inlen);
    pqc_shake128_finalize(&state->ctx);
}

static inline void mlk_shake128_squeezeblocks(uint8_t *output, size_t nblocks,
                                              mlk_shake128ctx *state)
{
    pqc_shake128_squeeze(&state->ctx, output, nblocks * SHAKE128_RATE);
}

static inline void mlk_shake128_release(mlk_shake128ctx *state)
{
    pqc_memzero(state, sizeof *state);
}

static inline void mlk_shake256(uint8_t *output, size_t outlen,
                                const uint8_t *input, size_t inlen)
{
    pqc_shake256(output, outlen, input, inlen);
}

static inline void mlk_sha3_256(uint8_t *output, const uint8_t *input,
                                size_t inlen)
{
    pqc_sha3_256(output, input, inlen);
}

static inline void mlk_sha3_512(uint8_t *output, const uint8_t *input,
                                size_t inlen)
{
    pqc_sha3_512(output, input, inlen);
}

#endif /* PQC_MLKEM_NATIVE_FIPS202_H */
