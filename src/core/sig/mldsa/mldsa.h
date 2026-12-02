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

/* ------------------------------------------------------------------ */
/*  Internal entry points (internal to the library)                     */
/* ------------------------------------------------------------------ */

/*
 * These expose the FIPS 204 "internal" functions, for the library's own
 * use: keys stored as seeds, HashML-DSA (pre-hash) signing, signing with
 * an externally computed mu, and known-answer tests. They take the
 * randomness as an argument instead of drawing it from the library RNG;
 * pqc_mldsa_keygen and pqc_mldsa_sign are built from the same code with
 * the bytes drawn by pqc_randombytes(). FIPS 204 section 3.4 restricts
 * the internal functions to the cryptographic module: they must not be
 * exposed in a way that lets an application choose M' or rnd freely.
 */

/** Length of the signing randomness rnd. */
#define PQC_MLDSA_RNDBYTES 32

/**
 * ML-DSA.KeyGen_internal(xi) (FIPS 204 Algorithm 6).
 *
 * @param seed  xi, 32 bytes. FIPS 204 permits storing a private key as
 *              this seed: the same 32 bytes always give the same (pk, sk).
 * @return PQC_OK, or PQC_ERROR_INVALID_ARGUMENT for a NULL pointer or an
 *         unknown parameter set.
 */
pqc_status_t pqc_mldsa_keygen_internal(const pqc_mldsa_params_t *params,
                                        uint8_t *pk, uint8_t *sk,
                                        const uint8_t seed[PQC_MLDSA_SEEDBYTES]);

/**
 * ML-DSA.Sign_internal(sk, M', rnd) (FIPS 204 Algorithm 7), with
 * M' = prefix || msg. mu = H(tr || prefix || msg, 64).
 *
 * The prefix is the caller's domain separation:
 *   pure ML-DSA:  0x00 || |ctx| || ctx            (what pqc_mldsa_sign uses)
 *   HashML-DSA:   0x01 || |ctx| || ctx || OID(PH) (msg is then PH(M))
 *   ACVP "internal" vectors: empty.
 *
 * @param rnd  32 bytes: fresh random bytes for the hedged variant, all
 *             zero for the deterministic variant (FIPS 204 section 3.4).
 * @return PQC_OK (with *siglen = params->sig_bytes) or an error.
 */
pqc_status_t pqc_mldsa_sign_internal(const pqc_mldsa_params_t *params,
                                      uint8_t *sig, size_t *siglen,
                                      const uint8_t *msg, size_t msglen,
                                      const uint8_t *prefix, size_t prefixlen,
                                      const uint8_t rnd[PQC_MLDSA_RNDBYTES],
                                      const uint8_t *sk);

/**
 * ML-DSA.Verify_internal(pk, M', sigma) (FIPS 204 Algorithm 8), with
 * M' = prefix || msg as for pqc_mldsa_sign_internal.
 *
 * @return PQC_OK if valid, PQC_ERROR_VERIFICATION_FAILED otherwise.
 */
pqc_status_t pqc_mldsa_verify_internal(const pqc_mldsa_params_t *params,
                                        const uint8_t *msg, size_t msglen,
                                        const uint8_t *prefix, size_t prefixlen,
                                        const uint8_t *sig, size_t siglen,
                                        const uint8_t *pk);

/**
 * Sign with an externally supplied message representative ("external mu"):
 * ML-DSA.Sign_internal from step 7 on, where the caller has computed
 * mu = H(H(pk, 64) || M', 64) itself (FIPS 204 Algorithm 7, step 6).
 *
 * @param mu   64 bytes.
 * @param rnd  32 bytes as for pqc_mldsa_sign_internal, or NULL to draw
 *             them from the library RNG (hedged).
 */
pqc_status_t pqc_mldsa_sign_mu(const pqc_mldsa_params_t *params,
                                uint8_t *sig, size_t *siglen,
                                const uint8_t mu[PQC_MLDSA_CRHBYTES],
                                const uint8_t rnd[PQC_MLDSA_RNDBYTES],
                                const uint8_t *sk);

/**
 * Verify against an externally supplied mu (see pqc_mldsa_sign_mu).
 *
 * @return PQC_OK if valid, PQC_ERROR_VERIFICATION_FAILED otherwise.
 */
pqc_status_t pqc_mldsa_verify_mu(const pqc_mldsa_params_t *params,
                                  const uint8_t mu[PQC_MLDSA_CRHBYTES],
                                  const uint8_t *sig, size_t siglen,
                                  const uint8_t *pk);

/**
 * HashML-DSA.Sign / HashML-DSA.Verify (FIPS 204 Algorithms 4 and 5).
 * oid_ph is DER(OID of PH) || PH(M); the message representative is
 * computed from M' = 0x01 || |ctx| || ctx || oid_ph.
 */
pqc_status_t pqc_mldsa_sign_prehash(const pqc_mldsa_params_t *params,
                                     uint8_t *sig, size_t *siglen,
                                     const uint8_t *oid_ph, size_t oid_ph_len,
                                     const uint8_t *ctx, size_t ctxlen,
                                     const uint8_t *sk);

pqc_status_t pqc_mldsa_verify_prehash(const pqc_mldsa_params_t *params,
                                       const uint8_t *oid_ph, size_t oid_ph_len,
                                       const uint8_t *ctx, size_t ctxlen,
                                       const uint8_t *sig, size_t siglen,
                                       const uint8_t *pk);

/**
 * External mu: mu = H(H(pk, 64) || M', 64) for pure ML-DSA, and
 * ML-DSA.Sign_internal / Verify_internal from that mu on (FIPS 204
 * Algorithms 7 and 8 with step 6 done by the caller).
 */
pqc_status_t pqc_mldsa_compute_mu(const pqc_mldsa_params_t *params,
                                   uint8_t mu[PQC_MLDSA_CRHBYTES],
                                   const uint8_t *msg, size_t msglen,
                                   const uint8_t *ctx, size_t ctxlen,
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
