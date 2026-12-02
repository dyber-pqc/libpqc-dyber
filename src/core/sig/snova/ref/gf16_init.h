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
#include <stdint.h>
#ifndef GF16_INIT_H
#define GF16_INIT_H
#include "gf16.h"

int gf16_tables_is_init = 0;

#ifdef __cplusplus
extern "C" {
#endif

/**
 * init gf16 tables
 */
void init_gf16_tables(void) {
    if (gf16_tables_is_init) {
        return;
    }
    gf16_tables_is_init = 1;
    uint8_t F_star[15] = {1, 2,  4, 8,  3,  6,  12, 11,
                          5, 10, 7, 14, 15, 13, 9};  // Z2[x]/(x^4+x+1)
    for (int i = 0; i < 16; ++i) {
        mt(0, i) = mt(i, 0) = 0;
    }

    for (int i = 0; i < 15; ++i)
        for (int j = 0; j < 15; ++j)
            mt(F_star[i], F_star[j]) = F_star[(i + j) % 15];
    {
        int g = F_star[1], g_inv = F_star[14], gn = 1, gn_inv = 1;
        inv4b[0] = 0;
        inv4b[1] = 1;
        for (int index = 0; index < 14; index++)
            inv4b[(gn = mt(gn, g))] = (gn_inv = mt(gn_inv, g_inv));
    }
}

#ifdef __cplusplus
}
#endif

#endif
