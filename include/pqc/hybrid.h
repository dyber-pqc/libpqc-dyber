/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 */

/**
 * @file hybrid.h
 * @brief Hybrid schemes: a post-quantum algorithm combined with a
 *        classical one.
 *
 * Hybrid schemes combine a post-quantum algorithm with a classical one.
 * They use the same PQC_KEM / PQC_SIG API — just pass the hybrid algorithm
 * name (e.g., "ML-KEM-768+X25519") to pqc_kem_new() or pqc_sig_new().
 *
 * The combined shared secret / signature contains both components,
 * ensuring security holds even if one algorithm is broken.
 *
 * The functions here list the hybrid names only; the same names also
 * appear in pqc_kem_algorithm_name() and pqc_sig_algorithm_name(). They
 * exist only in builds with PQC_ENABLE_HYBRID. All are thread-safe.
 */

#ifndef PQC_HYBRID_H
#define PQC_HYBRID_H

#include "pqc/kem.h"
#include "pqc/sig.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Number of hybrid KEMs.
 * @return The count; pqc_hybrid_kem_name() accepts 0 to count - 1.
 */
PQC_API int pqc_hybrid_kem_count(void);

/**
 * @brief Name of a hybrid KEM, for pqc_kem_new().
 * @param index 0 to pqc_hybrid_kem_count() - 1.
 * @return A static string, or NULL if @p index is out of range.
 */
PQC_API const char *pqc_hybrid_kem_name(int index);

/**
 * @brief Number of hybrid signature schemes.
 * @return The count; pqc_hybrid_sig_name() accepts 0 to count - 1.
 */
PQC_API int pqc_hybrid_sig_count(void);

/**
 * @brief Name of a hybrid signature scheme, for pqc_sig_new().
 * @param index 0 to pqc_hybrid_sig_count() - 1.
 * @return A static string, or NULL if @p index is out of range.
 */
PQC_API const char *pqc_hybrid_sig_name(int index);

#ifdef __cplusplus
}
#endif

#endif /* PQC_HYBRID_H */
