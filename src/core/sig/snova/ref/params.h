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
#ifndef PARAMS_H
#define PARAMS_H

#ifndef sk_is_seed
#define sk_is_seed 0
#endif

#ifndef v_SNOVA
#define v_SNOVA 24
#endif

#ifndef o_SNOVA
#define o_SNOVA 5
#endif

#ifndef l_SNOVA
#define l_SNOVA 4
#endif

#endif
