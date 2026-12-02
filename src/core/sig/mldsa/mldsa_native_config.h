/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * mldsa-native configuration for libpqc-dyber (MLD_CONFIG_FILE).
 *
 * This replaces mldsa-native's default mldsa/mldsa_native_config.h, which
 * is not vendored. Every option set here is one mldsa-native documents in
 * that file; the vendored sources in mldsa-native/ are unmodified. What
 * differs from the default configuration, and why:
 *
 *   MLD_CONFIG_MULTILEVEL_BUILD, MLD_CONFIG_NAMESPACE_PREFIX
 *       All three parameter sets are built into one library
 *       (mldsa_native_build.c), with symbols pqc_mldsa_native{44,65,87}_*
 *       for the level-specific code and pqc_mldsa_native_* for the shared
 *       code.
 *   MLD_CONFIG_INTERNAL_API_QUALIFIER static
 *       The internal functions stay inside mldsa_native_build.c; only the
 *       API in mldsa-native/mldsa_native.h is visible to mldsa.c.
 *   MLD_CONFIG_FIPS202_CUSTOM_HEADER, MLD_CONFIG_FIPS202X4_CUSTOM_HEADER
 *       SHAKE128 and SHAKE256 come from the library's Keccak
 *       (mldsa_native_fips202.h), which test_hash checks against FIPS 202.
 *   MLD_CONFIG_CUSTOM_RANDOMBYTES
 *       mld_randombytes() is pqc_randombytes(): the library RNG, including
 *       a callback installed with pqc_set_rng().
 *   MLD_CONFIG_CUSTOM_ZEROIZE
 *       mld_zeroize() is pqc_memzero(), as everywhere else in the library.
 *   MLD_CONFIG_CT_TESTING_ENABLED (PQC_CT_TESTING builds only)
 *       mldsa-native's own secret/public annotations become Valgrind
 *       client requests, as the library's PQC_CT_DECLASSIFY do.
 *
 * Not set, so the defaults apply: no native (assembly or intrinsics)
 * backend -- the portable C code is the code covered by the CBMC proofs
 * -- no keygen PCT, no context parameter, no reduced-RAM mode, stack
 * allocation, the default bound on signing attempts, value barriers in
 * inline assembly where the compiler supports it.
 */

#ifndef MLD_CONFIG_H
#define MLD_CONFIG_H

#define MLD_CONFIG_MULTILEVEL_BUILD
#define MLD_CONFIG_NAMESPACE_PREFIX pqc_mldsa_native
#define MLD_CONFIG_INTERNAL_API_QUALIFIER static

#define MLD_CONFIG_FIPS202_CUSTOM_HEADER "core/sig/mldsa/mldsa_native_fips202.h"
#define MLD_CONFIG_FIPS202X4_CUSTOM_HEADER "core/sig/mldsa/mldsa_native_fips202x4.h"

#if defined(PQC_CT_TESTING) && PQC_CT_TESTING
#define MLD_CONFIG_CT_TESTING_ENABLED
#endif

#if !defined(__ASSEMBLER__)
#include <stddef.h>
#include <stdint.h>
#include "pqc/common.h"
#include "pqc/rand.h"

#define MLD_CONFIG_CUSTOM_RANDOMBYTES
static inline int mld_randombytes(uint8_t *ptr, size_t len)
{
    return pqc_randombytes(ptr, len) == PQC_OK ? 0 : -1;
}

#define MLD_CONFIG_CUSTOM_ZEROIZE
static inline void mld_zeroize(void *ptr, size_t len)
{
    pqc_memzero(ptr, len);
}
#endif /* !__ASSEMBLER__ */

#endif /* MLD_CONFIG_H */
