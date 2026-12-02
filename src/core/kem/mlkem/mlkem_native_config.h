/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * mlkem-native configuration for libpqc-dyber (MLK_CONFIG_FILE).
 *
 * This replaces mlkem-native's default mlkem/mlkem_native_config.h, which
 * is not vendored. Every option set here is one mlkem-native documents in
 * that file; the vendored sources in mlkem-native/ are unmodified. What
 * differs from the default configuration, and why:
 *
 *   MLK_CONFIG_MULTILEVEL_BUILD, MLK_CONFIG_NAMESPACE_PREFIX
 *       All three parameter sets are built into one library
 *       (mlkem_native_build.c), with symbols pqc_mlkem_native{512,768,
 *       1024}_* for the level-specific code and pqc_mlkem_native_* for
 *       the shared code.
 *   MLK_CONFIG_INTERNAL_API_QUALIFIER static
 *       The internal functions stay inside mlkem_native_build.c; only the
 *       API in mlkem-native/mlkem_native.h is visible to mlkem.c.
 *   MLK_CONFIG_FIPS202_CUSTOM_HEADER, MLK_CONFIG_FIPS202X4_CUSTOM_HEADER
 *       SHA3-256, SHA3-512, SHAKE128 and SHAKE256 come from the library's
 *       Keccak (mlkem_native_fips202.h), so ML-KEM shares the FIPS 202
 *       code the rest of the library uses and is tested by test_hash.
 *   MLK_CONFIG_CUSTOM_RANDOMBYTES
 *       mlk_randombytes() is pqc_randombytes(): the library RNG, including
 *       a callback installed with pqc_set_rng().
 *   MLK_CONFIG_CUSTOM_ZEROIZE
 *       mlk_zeroize() is pqc_memzero(), as everywhere else in the library.
 *   MLK_CONFIG_CT_TESTING_ENABLED (PQC_CT_TESTING builds only)
 *       mlkem-native's own secret/public annotations become Valgrind
 *       client requests, as the library's PQC_CT_DECLASSIFY do.
 *
 * Not set, so the defaults apply: no native (assembly or intrinsics)
 * backend -- the portable C code is the code covered by the CBMC proofs
 * -- no keygen PCT, no context parameter, stack allocation, value
 * barriers in inline assembly where the compiler supports it.
 */

#ifndef MLK_CONFIG_H
#define MLK_CONFIG_H

#define MLK_CONFIG_MULTILEVEL_BUILD
#define MLK_CONFIG_NAMESPACE_PREFIX pqc_mlkem_native
#define MLK_CONFIG_INTERNAL_API_QUALIFIER static

#define MLK_CONFIG_FIPS202_CUSTOM_HEADER "core/kem/mlkem/mlkem_native_fips202.h"
#define MLK_CONFIG_FIPS202X4_CUSTOM_HEADER "core/kem/mlkem/mlkem_native_fips202x4.h"

#if defined(PQC_CT_TESTING) && PQC_CT_TESTING
#define MLK_CONFIG_CT_TESTING_ENABLED
#endif

#if !defined(__ASSEMBLER__)
#include <stddef.h>
#include <stdint.h>
#include "pqc/common.h"
#include "pqc/rand.h"

#define MLK_CONFIG_CUSTOM_RANDOMBYTES
static inline int mlk_randombytes(uint8_t *ptr, size_t len)
{
    return pqc_randombytes(ptr, len) == PQC_OK ? 0 : -1;
}

#define MLK_CONFIG_CUSTOM_ZEROIZE
static inline void mlk_zeroize(void *ptr, size_t len)
{
    pqc_memzero(ptr, len);
}
#endif /* !__ASSEMBLER__ */

#endif /* MLK_CONFIG_H */
