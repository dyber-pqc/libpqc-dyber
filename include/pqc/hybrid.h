/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Hybrid cryptographic scheme API (PQC + classical).
 */

#ifndef PQC_HYBRID_H
#define PQC_HYBRID_H

#include "pqc/kem.h"
#include "pqc/sig.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Hybrid schemes combine a post-quantum algorithm with a classical one.
 * They use the same PQC_KEM / PQC_SIG API — just pass the hybrid algorithm
 * name to pqc_kem_new() or pqc_sig_new().
 *
 * Standard constructions (interoperable; see docs/algorithms/hybrids.md):
 *   KEM  "X25519MLKEM768", "SecP256r1MLKEM768"   RFC 10024 (TLS 1.3 groups)
 *        "X-Wing"                  draft-connolly-cfrg-xwing-kem-11
 *   SIG  "MLDSA44-Ed25519-SHA512", "MLDSA44-ECDSA-P256-SHA256",
 *        "MLDSA65-Ed25519-SHA512", "MLDSA65-ECDSA-P256-SHA512"
 *                                  RFC 10073 (Composite ML-DSA)
 *
 * Deprecated: "ML-KEM-768+X25519", "ML-KEM-1024+P256", "ML-DSA-65+Ed25519"
 * and "ML-DSA-87+P256" use the library's own combiners, which nothing else
 * implements. They still work, but new code should use the names above.
 */

/* List available hybrid KEM algorithm names */
PQC_API int pqc_hybrid_kem_count(void);
PQC_API const char *pqc_hybrid_kem_name(int index);

/* List available hybrid signature algorithm names */
PQC_API int pqc_hybrid_sig_count(void);
PQC_API const char *pqc_hybrid_sig_name(int index);

#ifdef __cplusplus
}
#endif

#endif /* PQC_HYBRID_H */
