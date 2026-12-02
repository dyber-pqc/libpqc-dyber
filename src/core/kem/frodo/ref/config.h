/*
 * libpqc-dyber: replaces the reference's config.h. Only the portable
 * "fast generic" code is built (no AVX2, no AES-NI, no OpenSSL); the
 * including translation unit defines USE_AES128_FOR_A or
 * USE_SHAKE128_FOR_A.
 */
#ifndef _CONFIG_H_
#define _CONFIG_H_

#include <stdint.h>

#define USE_FAST_GENERIC
#define ALIGN_HEADER(N)
#define ALIGN_FOOTER(N)

#if !defined(USE_AES128_FOR_A) && !defined(USE_SHAKE128_FOR_A)
#error "define USE_AES128_FOR_A or USE_SHAKE128_FOR_A"
#endif

/* Matrix and secret-key entries are little-endian 16-bit words. */
#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && \
    (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
#define LE_TO_UINT16(n) ((uint16_t)(((((uint16_t)(n) & 0xFF)) << 8) | (((uint16_t)(n) & 0xFF00) >> 8)))
#define UINT16_TO_LE(n) ((uint16_t)(((((uint16_t)(n) & 0xFF)) << 8) | (((uint16_t)(n) & 0xFF00) >> 8)))
#else
#define LE_TO_UINT16(n) (n)
#define UINT16_TO_LE(n) (n)
#endif

#endif
