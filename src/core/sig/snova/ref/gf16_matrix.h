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
#ifndef GF16M_H
#define GF16M_H

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "deriv_params.h"
#include "gf16.h"

#define get_gf16m(gf16m, x, y) (gf16m[(((x)*rank) + (y))])
#define set_gf16m(gf16m, x, y, value) (gf16m[(((x)*rank) + (y))] = value)

typedef gf16_t gf16m_t[sq_rank];

#endif
