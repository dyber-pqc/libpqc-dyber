/*
 * Vendored from MAYO-C, the MAYO team's implementation of MAYO for
 * round 2 of NIST's additional signatures (https://github.com/PQCMayo/
 * MAYO-C, tag round2, commit 11ff0f04eb58), Apache-2.0: see LICENSE and
 * NOTICE in this directory. Modified for libpqc-dyber: local headers
 * are included with quotes; SHAKE256, the RNG and zeroization come from
 * the library (fips202.h, randombytes.h, mem.c); AES-128-CTR keeps its
 * key schedule on the stack; key generation, signing and verification
 * keep the expanded keys on the heap; the constant-time annotations use
 * PQC_CT_DECLASSIFY; four later upstream fixes are backported.
 * See ../README.md.
 */

// SPDX-License-Identifier: Apache-2.0

#ifndef ARITHMETIC_H
#define ARITHMETIC_H

#include <stdint.h>
#include "mayo.h"
#include <stdint.h>
#include <stddef.h>

#if defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
#ifndef TARGET_BIG_ENDIAN
#define TARGET_BIG_ENDIAN
#endif
#endif

#if defined(MAYO_AVX) || defined(MAYO_NEON)
    #include "shuffle_arithmetic.h"
#elif defined(MAYO_M4)
    #include "m4_arithmetic.h"
#else
    #include "generic_arithmetic.h"
#endif

static
inline void vec_mul_add_u64(const int legs, const uint64_t *in, unsigned char a, uint64_t *acc) {
    uint32_t tab = mul_table(a);

    uint64_t lsb_ask = 0x1111111111111111ULL;

    for(int i=0; i < legs; i++){
        acc[i] ^= ( in[i]       & lsb_ask) * (tab & 0xff)
                ^ ((in[i] >> 1) & lsb_ask) * ((tab >> 8)  & 0xf)
                ^ ((in[i] >> 2) & lsb_ask) * ((tab >> 16) & 0xf)
                ^ ((in[i] >> 3) & lsb_ask) * ((tab >> 24) & 0xf);
    }
}

// Calculate Upper in KeyGen
#define m_upper MAYO_NAMESPACE(m_upper)
void m_upper(const mayo_params_t* p, const uint64_t *in, uint64_t *out, int size);

// Sample solution in Sign
#define sample_solution MAYO_NAMESPACE(sample_solution)
int sample_solution(const mayo_params_t *p, unsigned char *A, const unsigned char *y, const unsigned char *r, unsigned char *x, int k, int o, int m, int A_cols);

#endif

