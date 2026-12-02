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
* Abstract: noise sampling functions
*********************************************************************************************/

#include "fips202.h"


void frodo_sample_n(uint16_t *s, const size_t n) 
{ // Fills vector s with n samples from the noise distribution which requires 16 bits to sample. 
  // The distribution is specified by its CDF.
  // Input: pseudo-random values (2*n bytes) passed in s. The input is overwritten by the output.
    unsigned int i, j;

    for (i = 0; i < n; ++i) {
        uint16_t sample = 0;
        uint16_t prnd = s[i] >> 1;    // Drop the least significant bit
        uint16_t sign = s[i] & 0x1;    // Pick the least significant bit

        // No need to compare with the last value.
        for (j = 0; j < (unsigned int)(CDF_TABLE_LEN - 1); j++) {
            // Constant time comparison: 1 if CDF_TABLE[j] < s, 0 otherwise. Uses the fact that CDF_TABLE[j] and s fit in 15 bits.
            sample += (uint16_t)(CDF_TABLE[j] - prnd) >> 15;
        }
        // Assuming that sign is either 0 or 1, flips sample iff sign = 1
        s[i] = ((-sign) ^ sample) + sign;
    }
}
