/*
 * libpqc-dyber: replaces the reference's sha3.h. The same SHAKE wrappers
 * (SHAKE128 for category 1, SHAKE256 otherwise, as the reference selects
 * them) over the library's incremental SHAKE, with size_t lengths where
 * the reference used unsigned int.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>
#include "core/common/hash/sha3.h"

#if defined(CATEGORY_1)
#define SHAKE_STATE_STRUCT pqc_shake128_ctx
#define CROSS_SHAKE_(f) pqc_shake128_##f
#else
#define SHAKE_STATE_STRUCT pqc_shake256_ctx
#define CROSS_SHAKE_(f) pqc_shake256_##f
#endif

static inline
void xof_shake_init(SHAKE_STATE_STRUCT *state, int val)
{
   (void)val;
   CROSS_SHAKE_(init)(state);
}

static inline
void xof_shake_update(SHAKE_STATE_STRUCT *state,
                      const unsigned char *input,
                      size_t inputByteLen)
{
   CROSS_SHAKE_(absorb)(state, (const uint8_t *)input, inputByteLen);
}

static inline
void xof_shake_final(SHAKE_STATE_STRUCT *state)
{
   CROSS_SHAKE_(finalize)(state);
}

static inline
void xof_shake_extract(SHAKE_STATE_STRUCT *state,
                       unsigned char *output,
                       size_t outputByteLen)
{
   CROSS_SHAKE_(squeeze)(state, (uint8_t *)output, outputByteLen);
}
