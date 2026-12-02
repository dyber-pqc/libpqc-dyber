/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * libpqc constants for assembly sources.
 *
 * The headers in include/pqc/ declare C types and cannot be included
 * from a .S file, so the values an assembly caller needs are repeated
 * here as plain
 * #defines (preprocess the .S with cc, as `cc -c file.S` does).
 * check_constants.c asserts at compile time that every value equals the
 * C header's; `make test` builds it first.
 *
 * Function names are the C ones (pqc_kem_new, pqc_sig_sign, ...), called
 * with the platform's C calling convention; see README.md.
 */

#ifndef PQC_ASM_H
#define PQC_ASM_H

/* pqc_status_t (include/pqc/common.h) */
#define PQC_OK                           0
#define PQC_ERROR                       (-1)
#define PQC_ERROR_INVALID_ARGUMENT      (-2)
#define PQC_ERROR_ALLOC                 (-3)
#define PQC_ERROR_NOT_SUPPORTED         (-4)
#define PQC_ERROR_INVALID_KEY           (-5)
#define PQC_ERROR_VERIFICATION_FAILED   (-6)
#define PQC_ERROR_DECAPSULATION_FAILED  (-7)
#define PQC_ERROR_RNG_FAILED            (-8)
#define PQC_ERROR_BUFFER_TOO_SMALL      (-9)
#define PQC_ERROR_INTERNAL              (-10)
#define PQC_ERROR_STATE_EXHAUSTED       (-11)

/* pqc_alg_type_t */
#define PQC_ALG_TYPE_KEM                 1
#define PQC_ALG_TYPE_SIG                 2
#define PQC_ALG_TYPE_SIG_STATEFUL        3
#define PQC_ALG_TYPE_HYBRID_KEM          4
#define PQC_ALG_TYPE_HYBRID_SIG          5

#endif /* PQC_ASM_H */
