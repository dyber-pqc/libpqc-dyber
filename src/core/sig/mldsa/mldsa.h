/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * ML-DSA (FIPS 204) - Module-Lattice-Based Digital Signature Algorithm.
 * Public interface for key generation, signing, and verification.
 */

#ifndef PQC_MLDSA_H
#define PQC_MLDSA_H

#include <stddef.h>
#include <stdint.h>

#include "pqc/common.h"
#include "core/sig/mldsa/mldsa_params.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Longest context string FIPS 204 permits (it is length-prefixed in one byte). */
#define PQC_MLDSA_MAX_CTX_BYTES 255

/**
 * Generate an ML-DSA key pair.
 *
 * @param params  Parameter set (PQC_MLDSA_44, PQC_MLDSA_65, PQC_MLDSA_87).
 * @param pk      Output public key (params->pk_bytes).
 * @param sk      Output secret key (params->sk_bytes).
 * @return PQC_OK on success.
 */
pqc_status_t pqc_mldsa_keygen(const pqc_mldsa_params_t *params,
                               uint8_t *pk, uint8_t *sk);

/**
 * ML-DSA.KeyGen_internal(xi) (FIPS 204 Algorithm 6): the key pair for a
 * 32-byte seed xi (RFC 9881 "seed" private key). Draws nothing from the
 * RNG. xi may overlap pk or sk.
 */
pqc_status_t pqc_mldsa_keygen_internal(const pqc_mldsa_params_t *params,
                                        uint8_t *pk, uint8_t *sk,
                                        const uint8_t *xi);

/**
 * Recompute the public key belonging to an expanded secret key, checking
 * that the secret key is internally consistent (s1, s2 in range, t0 and
 * tr = H(pk) as key generation would produce them).
 *
 * @return PQC_OK, PQC_ERROR_INVALID_KEY if sk is inconsistent, or
 *         PQC_ERROR_ALLOC.
 */
pqc_status_t pqc_mldsa_pk_from_sk(const pqc_mldsa_params_t *params,
                                   uint8_t *pk, const uint8_t *sk);

/**
 * Generate an ML-DSA signature (FIPS 204 Algorithm 2, ML-DSA.Sign, hedged).
 *
 * @param params   Parameter set.
 * @param sig      Output signature buffer (params->sig_bytes).
 * @param siglen   Actual signature length written (output).
 * @param msg      Message to sign.
 * @param msglen   Length of message in bytes.
 * @param ctx      Context string (may be NULL if ctxlen is 0).
 * @param ctxlen   Context length, 0..PQC_MLDSA_MAX_CTX_BYTES.
 * @param sk       Secret key.
 * @return PQC_OK on success, PQC_ERROR_INVALID_ARGUMENT if ctxlen > 255.
 */
pqc_status_t pqc_mldsa_sign(const pqc_mldsa_params_t *params,
                             uint8_t *sig, size_t *siglen,
                             const uint8_t *msg, size_t msglen,
                             const uint8_t *ctx, size_t ctxlen,
                             const uint8_t *sk);

/**
 * Verify an ML-DSA signature (FIPS 204 Algorithm 3, ML-DSA.Verify).
 *
 * @param params   Parameter set.
 * @param msg      Message that was signed.
 * @param msglen   Length of message in bytes.
 * @param ctx      Context string the signature was made under.
 * @param ctxlen   Context length; > 255 never verifies.
 * @param sig      Signature to verify.
 * @param siglen   Length of signature in bytes.
 * @param pk       Public key.
 * @return PQC_OK if valid, PQC_ERROR_VERIFICATION_FAILED otherwise.
 */
pqc_status_t pqc_mldsa_verify(const pqc_mldsa_params_t *params,
                               const uint8_t *msg, size_t msglen,
                               const uint8_t *ctx, size_t ctxlen,
                               const uint8_t *sig, size_t siglen,
                               const uint8_t *pk);

/**
 * Register all ML-DSA variants with the signature vtable system.
 * Called during pqc_init().
 *
 * @return 0 on success, nonzero on failure.
 */
int pqc_sig_mldsa_register(void);

#ifdef __cplusplus
}
#endif

#endif /* PQC_MLDSA_H */
