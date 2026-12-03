/*
 * Vendored from the UOV reference implementation, NIST round 2
 * (https://github.com/pqov/pqov, tag round2, commit 49dc53c09717),
 * which is dedicated to the public domain (CC0) or, at your option,
 * licensed under Apache-2.0. Changes for libpqc-dyber: SHAKE256 and
 * the RNG come from the library (utils_hash.h, utils_randombytes.h),
 * randombytes() reports failure and key generation and signing
 * return it, the AES-128 functions are prefixed per parameter set
 * (namespace.h), and the reference's Valgrind markers for the
 * vinegar retry and pk_seed are PQC_CT_DECLASSIFY (ctgrind), and
 * gf16.h passes the bits it multiplies by through a value barrier
 * so that clang keeps them branch-free. See ../README.md.
 */
// SPDX-License-Identifier: CC0 OR Apache-2.0
/// @file utils_malloc.h
/// @brief the interface for adapting malloc functions.
///
///

#ifndef _UTILS_MALLOC_H_
#define _UTILS_MALLOC_H_

#include <stdlib.h>

#define ov_malloc malloc

static inline void ov_free(void *ptr, size_t len){
    (void) len;
    free(ptr);
}

#if !defined(PQM4)
#define _HAS_MEMALIGN_
#endif

#if defined(__GNUC__) || defined(__clang__)
#define PQOV_ALIGN  __attribute__((aligned(32)))
#elif defined(_MSC_VER)
#define PQOV_ALIGN  __declspec(align(32))
#else
#define PQOV_ALIGN
#endif

#endif // _UTILS_MALLOC_H_


