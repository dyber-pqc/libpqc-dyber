/*
 * Vendored from the SNOVA Round 2 reference implementation
 * (NIST round 2 package SNOVA_Round2.zip, Reference_Implementation/src;
 * identical to https://github.com/PQCLAB-SNOVA/SNOVA commit
 * 13182903755a), MIT licence, see LICENSE. Changes for libpqc-dyber:
 * the GNU __attribute__((aligned(32))) qualifiers are removed (not
 * portable, and the reference code does not rely on them), a
 * final newline is added where one was missing,
 * snova_set_zero() wipes through pqc_memzero() so the compiler cannot
 * drop it, and SHAKE256 and AES-128-CTR come from shims (shake/,
 * aes/). See ../README.md.
 */
#include "ct_functions.h"
#include <string.h>
#include "core/common/mem_internal.h"

int ct_is_negative(int val)
{
    return ((val >> 31) & 1);
}

// Constant time version of: (val != 0)
uint32_t ct_gf16_is_not_zero(uint8_t val)
{
    return (val | (val >> 1) | (val >> 2) | (val >> 3)) & 1;
}

uint32_t ct_xgf16_is_not_zero(uint32_t val)
{
    return (val | (val >> 3) | (val >> 6) | (val >> 9)) & 1;
}

void snova_set_zero(void *ptr, size_t size)
{
    pqc_memzero(ptr, size);
}
