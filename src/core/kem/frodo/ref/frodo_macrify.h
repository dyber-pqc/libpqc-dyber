/*
 * Vendored from the FrodoKEM reference implementation, release v1.0
 * (https://github.com/microsoft/PQCrypto-LWEKE, tag v1.0, commit
 * a2f9dec8917c), eFrodoKEM, which is the NIST round 3 FrodoKEM.
 * MIT licence, Copyright (c) Microsoft Corporation (aes_c.c is
 * tiny-AES, public domain). Changes for libpqc-dyber, made by
 * vendor_frodo.py: include paths are local; SHAKE, the RNG and the
 * build configuration come from the library (fips202.h, random.h,
 * config.h); the AES state is passed to the round functions rather
 * than kept in a file-scope pointer (concurrent calls raced on it);
 * 16-bit loads and stores through casted byte pointers are done
 * byte by byte (they could be misaligned); the CDF tables are
 * static const; seed_A, which is public, is declassified for
 * ctgrind. See ../README.md.
 */
/********************************************************************************************
* FrodoKEM: Learning with Errors Key Encapsulation
*
* Abstract: header for internal functions
*********************************************************************************************/

#ifndef _FRODO_MACRIFY_H_
#define _FRODO_MACRIFY_H_

#include <stddef.h>
#include <stdint.h>
#include "config.h"


void frodo_pack(unsigned char *out, const size_t outlen, const uint16_t *in, const size_t inlen, const unsigned char lsb);
void frodo_unpack(uint16_t *out, const size_t outlen, const unsigned char *in, const size_t inlen, const unsigned char lsb);
void frodo_sample_n(uint16_t *s, const size_t n);
int8_t ct_verify(const uint16_t *a, const uint16_t *b, size_t len);
void ct_select(uint8_t *r, const uint8_t *a, const uint8_t *b, size_t len, int8_t selector);
void clear_bytes(uint8_t *mem, size_t n);

int frodo_mul_add_as_plus_e(uint16_t *b, const uint16_t *s, const uint16_t *e, const uint8_t *seed_A);
int frodo_mul_add_sa_plus_e(uint16_t *b, const uint16_t *s, uint16_t *e, const uint8_t *seed_A);
void frodo_mul_add_sb_plus_e(uint16_t *out, const uint16_t *b, const uint16_t *s, const uint16_t *e);
void frodo_mul_bs(uint16_t *out, const uint16_t *b, const uint16_t *s);

void frodo_add(uint16_t *out, const uint16_t *a, const uint16_t *b);
void frodo_sub(uint16_t *out, const uint16_t *a, const uint16_t *b);
void frodo_key_encode(uint16_t *out, const uint16_t *in);
void frodo_key_decode(uint16_t *out, const uint16_t *in);

#endif
