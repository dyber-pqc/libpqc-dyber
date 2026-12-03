/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * FIPS 202 for mldsa-native (MLD_CONFIG_FIPS202_CUSTOM_HEADER): the
 * incremental SHAKE128 / SHAKE256 interface mldsa-native's FIPS202.md
 * specifies, over the library's SHA-3 / SHAKE (core/common/hash/sha3.h).
 *
 * mldsa-native's CBMC proofs treat these functions through their
 * contracts in mldsa/src/fips202/fips202.h: inputs and outputs do not
 * alias, each call writes only its output and its context, and a context
 * is zeroized on release. The functions below keep to that. The proofs do
 * not cover this file or the library's Keccak; test_hash checks the
 * latter against the FIPS 202 vectors.
 */

#ifndef PQC_MLDSA_NATIVE_FIPS202_H
#define PQC_MLDSA_NATIVE_FIPS202_H

#include <stddef.h>
#include <stdint.h>

#include "pqc/common.h"
#include "core/common/hash/sha3.h"

#define SHAKE128_RATE 168
#define SHAKE256_RATE 136
#define SHA3_256_RATE 136
#define SHA3_512_RATE 72
#define SHA3_256_HASHBYTES 32
#define SHA3_512_HASHBYTES 64

typedef struct {
    pqc_shake128_ctx ctx;
} mld_shake128ctx;

typedef struct {
    pqc_shake256_ctx ctx;
} mld_shake256ctx;

static inline void mld_shake128_init(mld_shake128ctx *state)
{
    pqc_shake128_init(&state->ctx);
}

static inline void mld_shake128_absorb(mld_shake128ctx *state,
                                       const uint8_t *in, size_t inlen)
{
    pqc_shake128_absorb(&state->ctx, in, inlen);
}

static inline void mld_shake128_finalize(mld_shake128ctx *state)
{
    pqc_shake128_finalize(&state->ctx);
}

static inline void mld_shake128_squeeze(uint8_t *out, size_t outlen,
                                        mld_shake128ctx *state)
{
    pqc_shake128_squeeze(&state->ctx, out, outlen);
}

static inline void mld_shake128_release(mld_shake128ctx *state)
{
    pqc_memzero(state, sizeof *state);
}

static inline void mld_shake256_init(mld_shake256ctx *state)
{
    pqc_shake256_init(&state->ctx);
}

static inline void mld_shake256_absorb(mld_shake256ctx *state,
                                       const uint8_t *in, size_t inlen)
{
    pqc_shake256_absorb(&state->ctx, in, inlen);
}

static inline void mld_shake256_finalize(mld_shake256ctx *state)
{
    pqc_shake256_finalize(&state->ctx);
}

static inline void mld_shake256_squeeze(uint8_t *out, size_t outlen,
                                        mld_shake256ctx *state)
{
    pqc_shake256_squeeze(&state->ctx, out, outlen);
}

static inline void mld_shake256_release(mld_shake256ctx *state)
{
    pqc_memzero(state, sizeof *state);
}

static inline void mld_shake256(uint8_t *out, size_t outlen,
                                const uint8_t *in, size_t inlen)
{
    pqc_shake256(out, outlen, in, inlen);
}

#endif /* PQC_MLDSA_NATIVE_FIPS202_H */
