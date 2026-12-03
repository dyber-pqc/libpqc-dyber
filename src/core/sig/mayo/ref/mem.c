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

#include <string.h>
#include <stdlib.h>
#include <stdint.h>
#include "pqc/common.h"

void mayo_secure_free(void *mem, size_t size) {
    if (mem) {
        pqc_memzero(mem, size);
        free(mem);
    }
}
void mayo_secure_clear(void *mem, size_t size) {
    pqc_memzero(mem, size);
}

volatile uint32_t uint32_t_blocker = 0;
volatile uint64_t uint64_t_blocker = 0;
volatile unsigned char unsigned_char_blocker = 0;
