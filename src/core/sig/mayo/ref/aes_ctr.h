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

#ifndef AESCTR_H
#define AESCTR_H

#include <stddef.h>
#include <stdint.h>

void AES_256_ECB(const uint8_t *input, const uint8_t *key, uint8_t *output);
#define AES_ECB_encrypt AES_256_ECB

#ifdef ENABLE_AESNI
int AES_128_CTR_NI(unsigned char *output, size_t outputByteLen,
                   const unsigned char *input, size_t inputByteLen);
int AES_128_CTR_4R_NI(unsigned char *output, size_t outputByteLen,
                      const unsigned char *input, size_t inputByteLen);
#define AES_128_CTR AES_128_CTR_NI
#else
#ifdef ENABLE_AESNEON
int AES_128_CTR_NEON(unsigned char *output, size_t outputByteLen,
                   const unsigned char *input, size_t inputByteLen);
int AES_128_CTR_4R_NI(unsigned char *output, size_t outputByteLen,
                      const unsigned char *input, size_t inputByteLen);
#define AES_128_CTR AES_128_CTR_NEON
#else
int AES_128_CTR(unsigned char *output, size_t outputByteLen,
                const unsigned char *input, size_t inputByteLen);
#endif
#endif

#endif

