/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Standardised PQ/T hybrids (internal interface).
 *
 *   X25519MLKEM768, SecP256r1MLKEM768   RFC 10024 (TLS 1.3 hybrid groups,
 *                                       published from
 *                                       draft-ietf-tls-ecdhe-mlkem-05)
 *   X-Wing                              draft-connolly-cfrg-xwing-kem-11
 *   Composite ML-DSA                    RFC 10073 (published from
 *                                       draft-ietf-lamps-pq-composite-sigs-19)
 *
 * The public API reaches these through pqc_kem_new() / pqc_sig_new() with
 * the names in pqc/algorithms.h. The derandomised entry points below exist
 * so the known-answer tests can feed the published vectors' seeds in; the
 * registered (randomised) functions are these with random inputs.
 */

#ifndef PQC_STD_HYBRID_H
#define PQC_STD_HYBRID_H

#include <stddef.h>
#include <stdint.h>

#include "pqc/common.h"
#include "core/kem/kem_internal.h"
#include "core/sig/sig_internal.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/* X25519MLKEM768 (RFC 10024, TLS supported group 0x11EC)               */
/*                                                                      */
/*   pk (client key_share) = ML-KEM-768 ek (1184) || X25519 pub (32)    */
/*   sk                    = ML-KEM-768 dk (2400) || X25519 priv (32)   */
/*   ct (server key_share) = ML-KEM-768 ct (1088) || X25519 pub (32)    */
/*   ss                    = ML-KEM ss (32) || X25519 ss (32)           */
/* ------------------------------------------------------------------ */

#define PQC_X25519MLKEM768_PK_BYTES 1216
#define PQC_X25519MLKEM768_SK_BYTES 2432
#define PQC_X25519MLKEM768_CT_BYTES 1120
#define PQC_X25519MLKEM768_SS_BYTES 64

/* mlkem_coins = d || z; x25519_sk is the client's ephemeral X25519 key. */
pqc_status_t pqc_x25519mlkem768_keygen_derand(uint8_t *pk, uint8_t *sk,
                                               const uint8_t mlkem_coins[64],
                                               const uint8_t x25519_sk[32]);
/* m is ML-KEM's encapsulation randomness; x25519_sk the server's. */
pqc_status_t pqc_x25519mlkem768_encaps_derand(uint8_t *ct, uint8_t *ss,
                                               const uint8_t *pk,
                                               const uint8_t m[32],
                                               const uint8_t x25519_sk[32]);
pqc_status_t pqc_x25519mlkem768_decaps(uint8_t *ss, const uint8_t *ct,
                                        const uint8_t *sk);

/* ------------------------------------------------------------------ */
/* SecP256r1MLKEM768 (RFC 10024, TLS supported group 0x11EB)            */
/*                                                                      */
/*   pk (client key_share) = P-256 point (65) || ML-KEM-768 ek (1184)   */
/*   sk                    = P-256 scalar (32) || ML-KEM-768 dk (2400)  */
/*   ct (server key_share) = P-256 point (65) || ML-KEM-768 ct (1088)   */
/*   ss                    = ECDH x-coordinate (32) || ML-KEM ss (32)   */
/*                                                                      */
/* Points are uncompressed (04 || X || Y).                              */
/* ------------------------------------------------------------------ */

#define PQC_SECP256R1MLKEM768_PK_BYTES 1249
#define PQC_SECP256R1MLKEM768_SK_BYTES 2432
#define PQC_SECP256R1MLKEM768_CT_BYTES 1153
#define PQC_SECP256R1MLKEM768_SS_BYTES 64

/* p256_sk must be in [1, n-1]; PQC_ERROR_INVALID_KEY otherwise. */
pqc_status_t pqc_secp256r1mlkem768_keygen_derand(uint8_t *pk, uint8_t *sk,
                                                  const uint8_t p256_sk[32],
                                                  const uint8_t mlkem_coins[64]);
pqc_status_t pqc_secp256r1mlkem768_encaps_derand(uint8_t *ct, uint8_t *ss,
                                                  const uint8_t *pk,
                                                  const uint8_t p256_sk[32],
                                                  const uint8_t m[32]);
pqc_status_t pqc_secp256r1mlkem768_decaps(uint8_t *ss, const uint8_t *ct,
                                           const uint8_t *sk);

/* ------------------------------------------------------------------ */
/* X-Wing (draft-connolly-cfrg-xwing-kem-11)                            */
/*                                                                      */
/*   sk = 32-byte seed; pk = ML-KEM-768 ek || X25519 pub (1216)         */
/*   ct = ML-KEM-768 ct || X25519 ephemeral pub (1120); ss = 32 bytes   */
/* ------------------------------------------------------------------ */

#define PQC_XWING_PK_BYTES 1216
#define PQC_XWING_SK_BYTES 32
#define PQC_XWING_CT_BYTES 1120
#define PQC_XWING_SS_BYTES 32

/* GenerateKeyPairDerand(seed) (section 5.2.1): sk = seed. */
pqc_status_t pqc_xwing_keygen_derand(uint8_t *pk, uint8_t *sk,
                                      const uint8_t seed[32]);
/* EncapsulateDerand(pk, eseed) (section 5.4.1). */
pqc_status_t pqc_xwing_encaps_derand(uint8_t *ct, uint8_t *ss,
                                      const uint8_t *pk,
                                      const uint8_t eseed[64]);
pqc_status_t pqc_xwing_decaps(uint8_t *ss, const uint8_t *ct,
                               const uint8_t *sk);

/* ------------------------------------------------------------------ */
/* Composite ML-DSA (RFC 10073)                                         */
/* ------------------------------------------------------------------ */

typedef enum {
    PQC_COMPOSITE_TRAD_ED25519 = 1,
    PQC_COMPOSITE_TRAD_ECDSA_P256 = 2
} pqc_composite_trad_t;

typedef struct pqc_composite_mldsa_params_s pqc_composite_mldsa_params_t;

extern const pqc_composite_mldsa_params_t PQC_COMPOSITE_MLDSA44_ED25519_SHA512;
extern const pqc_composite_mldsa_params_t PQC_COMPOSITE_MLDSA44_ECDSA_P256_SHA256;
extern const pqc_composite_mldsa_params_t PQC_COMPOSITE_MLDSA65_ED25519_SHA512;
extern const pqc_composite_mldsa_params_t PQC_COMPOSITE_MLDSA65_ECDSA_P256_SHA512;

/* Prefix (32) + longest label (37) + 1 + ctx (255) + SHA-512 (64). */
#define PQC_COMPOSITE_MAX_MPRIME_BYTES (32 + 37 + 1 + 255 + 64)

/* Sizes of the serialised keys and the largest signature (RFC 10073
 * Appendix A). */
size_t pqc_composite_mldsa_pk_bytes(const pqc_composite_mldsa_params_t *p);
size_t pqc_composite_mldsa_sk_bytes(const pqc_composite_mldsa_params_t *p);
size_t pqc_composite_mldsa_max_sig_bytes(const pqc_composite_mldsa_params_t *p);

/* M' = Prefix || Label || len(ctx) || ctx || PH(M) (section 3.2 step 2).
 * out needs PQC_COMPOSITE_MAX_MPRIME_BYTES. */
pqc_status_t pqc_composite_mldsa_message_rep(
    const pqc_composite_mldsa_params_t *p,
    uint8_t *out, size_t *outlen,
    const uint8_t *msg, size_t msglen,
    const uint8_t *ctx, size_t ctxlen);

/* KeyGen with the component secrets given: mldsa_seed is xi; trad_sk is
 * the Ed25519 private key, or the ECDSA P-256 scalar (in [1, n-1]). */
pqc_status_t pqc_composite_mldsa_keygen_derand(
    const pqc_composite_mldsa_params_t *p,
    uint8_t *pk, uint8_t *sk,
    const uint8_t mldsa_seed[32], const uint8_t trad_sk[32]);

pqc_status_t pqc_composite_mldsa_sign(
    const pqc_composite_mldsa_params_t *p,
    uint8_t *sig, size_t *siglen,
    const uint8_t *msg, size_t msglen,
    const uint8_t *ctx, size_t ctxlen,
    const uint8_t *sk);

pqc_status_t pqc_composite_mldsa_verify(
    const pqc_composite_mldsa_params_t *p,
    const uint8_t *msg, size_t msglen,
    const uint8_t *ctx, size_t ctxlen,
    const uint8_t *sig, size_t siglen,
    const uint8_t *pk);

/* ------------------------------------------------------------------ */
/* Vtables, registered by pqc_hybrid_kem_register() and                 */
/* pqc_hybrid_sig_register().                                           */
/* ------------------------------------------------------------------ */

extern const pqc_kem_vtable_t pqc_x25519mlkem768_vtable;
extern const pqc_kem_vtable_t pqc_secp256r1mlkem768_vtable;
extern const pqc_kem_vtable_t pqc_xwing_vtable;

extern const pqc_sig_vtable_t pqc_composite_mldsa44_ed25519_vtable;
extern const pqc_sig_vtable_t pqc_composite_mldsa44_ecdsa_p256_vtable;
extern const pqc_sig_vtable_t pqc_composite_mldsa65_ed25519_vtable;
extern const pqc_sig_vtable_t pqc_composite_mldsa65_ecdsa_p256_vtable;

#ifdef __cplusplus
}
#endif

#endif /* PQC_STD_HYBRID_H */
