/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * The TLS 1.3 hybrid key-agreement groups of RFC 10024 (published from
 * draft-ietf-tls-ecdhe-mlkem-05), mapped onto the KEM API:
 *
 *   X25519MLKEM768     (supported group 0x11EC)
 *   SecP256r1MLKEM768  (supported group 0x11EB)
 *
 * TLS key agreement is a KEM run between client and server:
 *
 *   keygen  = the client builds its key_share. pk is the client's
 *             key_exchange value; sk is the client's private state (the
 *             ML-KEM decapsulation key and the ECDH private scalar).
 *   encaps  = the server answers. ct is the server's key_exchange value;
 *             ss is the shared secret fed into the TLS key schedule.
 *   decaps  = the client processes the server's key_share; ss as above.
 *
 * The byte layouts are those of RFC 10024 sections 4.1-4.3, including the
 * order of the components, which differs between the two groups:
 *
 *   X25519MLKEM768:    pk = ek || x25519,  ct = ct_M || x25519,
 *                      ss = ss_M || ss_X                       (ML-KEM first)
 *   SecP256r1MLKEM768: pk = point || ek,   ct = point || ct_M,
 *                      ss = x(ECDH) || ss_M                    (ECDH first)
 *
 * The shared secret is the plain concatenation: TLS 1.3 feeds it to HKDF,
 * which does the combining. Outside TLS this is not a secure combiner (the
 * transcript is what binds the ciphertext); use X-Wing for that.
 *
 * Validation required by the RFC:
 *   - the server checks the client's ek (FIPS 203 section 7.2);
 *   - an X25519 all-zero shared secret is rejected (RFC 8446 7.4.2);
 *   - a P-256 point must be uncompressed and on the curve.
 * Failures are reported as PQC_ERROR_INVALID_KEY (bad client share, at the
 * server) or PQC_ERROR_DECAPSULATION_FAILED (bad server share, at the
 * client); in both cases the output shared secret is zeroed.
 *
 * SecP384r1MLKEM1024 (0x11ED) is not provided: the library has no P-384.
 */

#include <string.h>
#include <stddef.h>
#include <stdint.h>

#include "pqc/common.h"
#include "pqc/algorithms.h"
#include "pqc/rand.h"
#include "core/kem/kem_internal.h"
#include "core/kem/mlkem/mlkem.h"

#include "x25519.h"
#include "ecdh_p256.h"
#include "std_hybrid.h"

#define MLKEM768_PK 1184
#define MLKEM768_SK 2400
#define MLKEM768_CT 1088
#define MLKEM_SS    32
#define X25519_LEN  32
#define P256_POINT  65
#define P256_SCALAR 32

/* ================================================================== */
/*  X25519MLKEM768                                                      */
/* ================================================================== */

pqc_status_t pqc_x25519mlkem768_keygen_derand(uint8_t *pk, uint8_t *sk,
                                               const uint8_t mlkem_coins[64],
                                               const uint8_t x25519_sk[32])
{
    pqc_status_t rc;

    if (!pk || !sk || !mlkem_coins || !x25519_sk)
        return PQC_ERROR_INVALID_ARGUMENT;

    rc = pqc_mlkem_keygen_derand(&PQC_MLKEM_768, pk, sk, mlkem_coins);
    if (rc != PQC_OK)
        return rc;

    memcpy(sk + MLKEM768_SK, x25519_sk, X25519_LEN);
    x25519_public_key(pk + MLKEM768_PK, x25519_sk);
    return PQC_OK;
}

pqc_status_t pqc_x25519mlkem768_encaps_derand(uint8_t *ct, uint8_t *ss,
                                               const uint8_t *pk,
                                               const uint8_t m[32],
                                               const uint8_t x25519_sk[32])
{
    pqc_status_t rc;

    if (!ct || !ss || !pk || !m || !x25519_sk)
        return PQC_ERROR_INVALID_ARGUMENT;

    /* ML-KEM part: includes the ek check of FIPS 203 section 7.2. */
    rc = pqc_mlkem_encaps_derand(&PQC_MLKEM_768, ct, ss, pk, m);
    if (rc != PQC_OK) {
        pqc_memzero(ss, PQC_X25519MLKEM768_SS_BYTES);
        return rc;
    }

    /* X25519 part: the server's share, and the shared secret with the
     * client's share. An all-zero result means the client sent a
     * low-order point. */
    x25519_public_key(ct + MLKEM768_CT, x25519_sk);
    if (x25519_shared_secret(ss + MLKEM_SS, pk + MLKEM768_PK, x25519_sk) != 0) {
        pqc_memzero(ss, PQC_X25519MLKEM768_SS_BYTES);
        return PQC_ERROR_INVALID_KEY;
    }
    return PQC_OK;
}

pqc_status_t pqc_x25519mlkem768_decaps(uint8_t *ss, const uint8_t *ct,
                                        const uint8_t *sk)
{
    pqc_status_t rc;

    if (!ss || !ct || !sk)
        return PQC_ERROR_INVALID_ARGUMENT;

    rc = pqc_mlkem_decaps(&PQC_MLKEM_768, ss, ct, sk);
    if (rc != PQC_OK) {
        pqc_memzero(ss, PQC_X25519MLKEM768_SS_BYTES);
        return rc;
    }

    if (x25519_shared_secret(ss + MLKEM_SS, ct + MLKEM768_CT,
                             sk + MLKEM768_SK) != 0) {
        pqc_memzero(ss, PQC_X25519MLKEM768_SS_BYTES);
        return PQC_ERROR_DECAPSULATION_FAILED;
    }
    return PQC_OK;
}

static pqc_status_t x25519mlkem768_keygen(uint8_t *pk, uint8_t *sk)
{
    uint8_t coins[64], xsk[X25519_LEN];
    pqc_status_t rc;

    if (pqc_randombytes(coins, sizeof coins) != PQC_OK ||
        pqc_randombytes(xsk, sizeof xsk) != PQC_OK) {
        rc = PQC_ERROR_RNG_FAILED;
    } else {
        rc = pqc_x25519mlkem768_keygen_derand(pk, sk, coins, xsk);
    }
    pqc_memzero(coins, sizeof coins);
    pqc_memzero(xsk, sizeof xsk);
    return rc;
}

static pqc_status_t x25519mlkem768_encaps(uint8_t *ct, uint8_t *ss,
                                          const uint8_t *pk)
{
    uint8_t m[32], xsk[X25519_LEN];
    pqc_status_t rc;

    if (pqc_randombytes(m, sizeof m) != PQC_OK ||
        pqc_randombytes(xsk, sizeof xsk) != PQC_OK) {
        rc = PQC_ERROR_RNG_FAILED;
    } else {
        rc = pqc_x25519mlkem768_encaps_derand(ct, ss, pk, m, xsk);
    }
    pqc_memzero(m, sizeof m);
    pqc_memzero(xsk, sizeof xsk);
    return rc;
}

/* ================================================================== */
/*  SecP256r1MLKEM768                                                   */
/* ================================================================== */

pqc_status_t pqc_secp256r1mlkem768_keygen_derand(uint8_t *pk, uint8_t *sk,
                                                  const uint8_t p256_sk[32],
                                                  const uint8_t mlkem_coins[64])
{
    pqc_status_t rc;

    if (!pk || !sk || !p256_sk || !mlkem_coins)
        return PQC_ERROR_INVALID_ARGUMENT;

    if (ecdh_p256_public_key(pk, p256_sk) != 0)
        return PQC_ERROR_INVALID_KEY;

    rc = pqc_mlkem_keygen_derand(&PQC_MLKEM_768, pk + P256_POINT,
                                 sk + P256_SCALAR, mlkem_coins);
    if (rc != PQC_OK)
        return rc;

    memcpy(sk, p256_sk, P256_SCALAR);
    return PQC_OK;
}

pqc_status_t pqc_secp256r1mlkem768_encaps_derand(uint8_t *ct, uint8_t *ss,
                                                  const uint8_t *pk,
                                                  const uint8_t p256_sk[32],
                                                  const uint8_t m[32])
{
    pqc_status_t rc;

    if (!ct || !ss || !pk || !p256_sk || !m)
        return PQC_ERROR_INVALID_ARGUMENT;

    /* ECDH part first: the shared x-coordinate with the client's point.
     * Fails if the point is not an uncompressed point on the curve. */
    if (ecdh_p256_shared_secret_x(ss, pk, p256_sk) != 0) {
        pqc_memzero(ss, PQC_SECP256R1MLKEM768_SS_BYTES);
        return PQC_ERROR_INVALID_KEY;
    }
    if (ecdh_p256_public_key(ct, p256_sk) != 0) {
        pqc_memzero(ss, PQC_SECP256R1MLKEM768_SS_BYTES);
        return PQC_ERROR_INVALID_KEY;
    }

    rc = pqc_mlkem_encaps_derand(&PQC_MLKEM_768, ct + P256_POINT,
                                 ss + P256_SCALAR, pk + P256_POINT, m);
    if (rc != PQC_OK) {
        pqc_memzero(ss, PQC_SECP256R1MLKEM768_SS_BYTES);
        return rc;
    }
    return PQC_OK;
}

pqc_status_t pqc_secp256r1mlkem768_decaps(uint8_t *ss, const uint8_t *ct,
                                           const uint8_t *sk)
{
    pqc_status_t rc;

    if (!ss || !ct || !sk)
        return PQC_ERROR_INVALID_ARGUMENT;

    if (ecdh_p256_shared_secret_x(ss, ct, sk) != 0) {
        pqc_memzero(ss, PQC_SECP256R1MLKEM768_SS_BYTES);
        return PQC_ERROR_DECAPSULATION_FAILED;
    }

    rc = pqc_mlkem_decaps(&PQC_MLKEM_768, ss + P256_SCALAR,
                          ct + P256_POINT, sk + P256_SCALAR);
    if (rc != PQC_OK) {
        pqc_memzero(ss, PQC_SECP256R1MLKEM768_SS_BYTES);
        return rc;
    }
    return PQC_OK;
}

static pqc_status_t secp256r1mlkem768_keygen(uint8_t *pk, uint8_t *sk)
{
    uint8_t point[P256_POINT], scalar[P256_SCALAR], coins[64];
    pqc_status_t rc;

    /* A uniform scalar in [1, n-1] (rejection sampling), then d || z. */
    if (ecdh_p256_keygen(point, scalar) != 0 ||
        pqc_randombytes(coins, sizeof coins) != PQC_OK) {
        rc = PQC_ERROR_RNG_FAILED;
    } else {
        rc = pqc_secp256r1mlkem768_keygen_derand(pk, sk, scalar, coins);
    }
    pqc_memzero(scalar, sizeof scalar);
    pqc_memzero(coins, sizeof coins);
    return rc;
}

static pqc_status_t secp256r1mlkem768_encaps(uint8_t *ct, uint8_t *ss,
                                             const uint8_t *pk)
{
    uint8_t point[P256_POINT], scalar[P256_SCALAR], m[32];
    pqc_status_t rc;

    if (ecdh_p256_keygen(point, scalar) != 0 ||
        pqc_randombytes(m, sizeof m) != PQC_OK) {
        rc = PQC_ERROR_RNG_FAILED;
    } else {
        rc = pqc_secp256r1mlkem768_encaps_derand(ct, ss, pk, scalar, m);
    }
    pqc_memzero(scalar, sizeof scalar);
    pqc_memzero(m, sizeof m);
    return rc;
}

/* ================================================================== */
/*  Vtables                                                             */
/* ================================================================== */

const pqc_kem_vtable_t pqc_x25519mlkem768_vtable = {
    .algorithm_name     = PQC_KEM_X25519MLKEM768,
    .security_level     = PQC_SECURITY_LEVEL_3,
    .nist_standard      = "RFC 10024 (TLS group 0x11EC)",
    .public_key_size    = PQC_X25519MLKEM768_PK_BYTES,
    .secret_key_size    = PQC_X25519MLKEM768_SK_BYTES,
    .ciphertext_size    = PQC_X25519MLKEM768_CT_BYTES,
    .shared_secret_size = PQC_X25519MLKEM768_SS_BYTES,
    .keygen = x25519mlkem768_keygen,
    .encaps = x25519mlkem768_encaps,
    .decaps = pqc_x25519mlkem768_decaps,
};

const pqc_kem_vtable_t pqc_secp256r1mlkem768_vtable = {
    .algorithm_name     = PQC_KEM_SECP256R1MLKEM768,
    .security_level     = PQC_SECURITY_LEVEL_3,
    .nist_standard      = "RFC 10024 (TLS group 0x11EB)",
    .public_key_size    = PQC_SECP256R1MLKEM768_PK_BYTES,
    .secret_key_size    = PQC_SECP256R1MLKEM768_SK_BYTES,
    .ciphertext_size    = PQC_SECP256R1MLKEM768_CT_BYTES,
    .shared_secret_size = PQC_SECP256R1MLKEM768_SS_BYTES,
    .keygen = secp256r1mlkem768_keygen,
    .encaps = secp256r1mlkem768_encaps,
    .decaps = pqc_secp256r1mlkem768_decaps,
};
