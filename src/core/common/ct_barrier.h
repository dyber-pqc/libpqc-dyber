/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Value barriers: keep the compiler from seeing what a value is.
 *
 * Constant-time code selects with masks (r = (a & m) | (b & ~m)) and
 * multiplies by single bits (r = a * (b & 1)). An optimising compiler that
 * can prove m is 0 or all-ones, or that the bit is 0 or 1, may turn either
 * into a conditional branch, a branch around a loop ("unswitching"), or a
 * load whose address depends on m. clang -O2 does all three; ctgrind
 * (tests/ct) found them in several vendored implementations.
 *
 * pqc_ct_barrier_*(x) returns x unchanged, but through an empty asm
 * statement whose output the compiler cannot reason about. Applied to the
 * mask or the bit, it keeps the arithmetic branch-free. The asm is not
 * volatile, so a barrier on a loop-invariant value can still be hoisted
 * out of the loop. A barrier on a per-element value also stops the loop
 * from being vectorised, which is what is wanted where a vector shift
 * would take a secret count (Valgrind cannot check those; see
 * tests/ct/README.md).
 *
 * The result is always the same value, so outputs do not change. Compilers
 * without GNU inline asm get a volatile round trip, which is weaker but
 * has the same effect on the compilers in use (MSVC).
 */

#ifndef PQC_CT_BARRIER_H
#define PQC_CT_BARRIER_H

#include <stdint.h>

static inline uint32_t pqc_ct_barrier_u32(uint32_t x)
{
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+r"(x));
#else
    volatile uint32_t v = x;
    x = v;
#endif
    return x;
}

static inline uint64_t pqc_ct_barrier_u64(uint64_t x)
{
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+r"(x));
#else
    volatile uint64_t v = x;
    x = v;
#endif
    return x;
}

#endif /* PQC_CT_BARRIER_H */
