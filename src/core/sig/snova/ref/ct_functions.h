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
/**
 * Constant time functions and miscellaneous.
 * Put in a separate file to prevent compiler over-optimisation.
 *
 * See "Compiler-introduced timing leak in Kyber reference implementation"
 * https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/hqbtIGFKIpU
 */

#ifndef CTFUN_H
#define CTFUN_H

#include <stdint.h>
#include <stddef.h>

int ct_is_negative(int val);
uint32_t ct_xgf16_is_not_zero(uint32_t val);
uint32_t ct_gf16_is_not_zero(uint8_t val);

void snova_set_zero(void *ptr, size_t size);
#define SNOVA_CLEAR(x) snova_set_zero(x, sizeof(x));

#define SNOVA_CLEAR_BYTE(x, byte) snova_set_zero(x, byte);

#endif
