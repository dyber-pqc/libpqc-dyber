/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * SNOVA key and signature sizes, as the vendored Round 2 reference
 * computes them (ref/deriv_params.h) for an SSK build. snova.c checks at
 * registration that every parameter set's vtable agrees with these.
 *
 *   public key  16-byte seed || P22, m*o*o l x l matrices over GF(16)
 *               packed two nibbles per byte:  16 + ceil(o^3 l^2 / 2)
 *   secret key  16-byte public seed || 32-byte private seed:  48
 *   signature   n l x l matrices, packed:  ceil(n l^2 / 2), then a
 *               16-byte salt:  16 + ceil(n l^2 / 2), n = v + o
 */

#ifndef PQC_SNOVA_PARAMS_H
#define PQC_SNOVA_PARAMS_H

#include <stddef.h>

#define PQC_SNOVA_PKBYTES(o, l) \
    (16 + (((size_t)(o) * (o) * (o) * (l) * (l) + 1) / 2))
#define PQC_SNOVA_SKBYTES 48
#define PQC_SNOVA_SIGBYTES(n, l) \
    (16 + (((size_t)(n) * (size_t)(l) * (size_t)(l) + 1) / 2))

/* SNOVA_24_5_4 (round 2, category 1) */
#define PQC_SNOVA_24_5_4_PUBLICKEYBYTES  PQC_SNOVA_PKBYTES(5, 4)        /* 1016 */
#define PQC_SNOVA_24_5_4_SECRETKEYBYTES  PQC_SNOVA_SKBYTES              /* 48 */
#define PQC_SNOVA_24_5_4_SIGBYTES        PQC_SNOVA_SIGBYTES(24 + 5, 4)  /* 248 */

/* SNOVA_25_8_3 (round 2, category 1) */
#define PQC_SNOVA_25_8_3_PUBLICKEYBYTES  PQC_SNOVA_PKBYTES(8, 3)        /* 2320 */
#define PQC_SNOVA_25_8_3_SECRETKEYBYTES  PQC_SNOVA_SKBYTES              /* 48 */
#define PQC_SNOVA_25_8_3_SIGBYTES        PQC_SNOVA_SIGBYTES(25 + 8, 3)  /* 165 */

/* (28, 17, 3): not a SNOVA parameter set; see snova_28_17_3.c */
#define PQC_SNOVA_28_17_3_PUBLICKEYBYTES PQC_SNOVA_PKBYTES(17, 3)       /* 22125 */
#define PQC_SNOVA_28_17_3_SECRETKEYBYTES PQC_SNOVA_SKBYTES              /* 48 */
#define PQC_SNOVA_28_17_3_SIGBYTES       PQC_SNOVA_SIGBYTES(28 + 17, 3) /* 219 */

#endif /* PQC_SNOVA_PARAMS_H */
