/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * X-Wing: general-purpose hybrid post-quantum KEM,
 * draft-connolly-cfrg-xwing-kem-11 (ML-KEM-768 + X25519, SHA3-256
 * combiner). Section numbers below refer to that draft.
 *
 *   sk (32)   = seed
 *   pk (1216) = pk_M (ML-KEM-768 ek, 1184) || pk_X (X25519, 32)
 *   ct (1120) = ct_M (ML-KEM-768 ct, 1088) || ct_X (X25519, 32)
 *   ss (32)   = SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)
 *
 * Unlike the TLS group X25519MLKEM768, X-Wing is a KEM in its own right:
 * the combiner binds the X25519 ciphertext and public key, so it can be
 * used outside TLS (HPKE, etc.).
 *
 * The X25519 outputs are used as computed, without the all-zero check
 * that TLS adds: the draft's Encapsulate and Decapsulate do not have it,
 * and its security argument does not need it.
 */

#include <string.h>
#include <stddef.h>
#include <stdint.h>

#include "pqc/common.h"
#include "pqc/algorithms.h"
#include "pqc/rand.h"
#include "core/kem/kem_internal.h"
#include "core/kem/mlkem/mlkem.h"
#include "core/common/hash/sha3.h"

#include "x25519.h"
#include "std_hybrid.h"

#define MLKEM768_PK 1184
#define MLKEM768_SK 2400
#define MLKEM768_CT 1088
#define X25519_LEN  32

/* XWingLabel = "\./" || "/^\" (section 5.3) */
static const uint8_t XWING_LABEL[6] = { 0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c };

/* The X25519 base point, u = 9. */
static const uint8_t X25519_BASE[32] = { 9 };

/* expandDecapsulationKey(sk) (section 5.2). sk_M needs MLKEM768_SK bytes;
 * pk_M may be NULL when the caller does not need it. */
static pqc_status_t xwing_expand(const uint8_t seed[32],
                                 uint8_t *sk_M, uint8_t *pk_M,
                                 uint8_t sk_X[32], uint8_t pk_X[32])
{
    uint8_t expanded[96];
    uint8_t pk_tmp[MLKEM768_PK];
    pqc_status_t rc;

    pqc_shake256(expanded, sizeof expanded, seed, 32);
    rc = pqc_mlkem_keygen_derand(&PQC_MLKEM_768, pk_M ? pk_M : pk_tmp,
                                 sk_M, expanded);
    memcpy(sk_X, expanded + 64, 32);
    x25519_scalarmult(pk_X, sk_X, X25519_BASE);

    pqc_memzero(expanded, sizeof expanded);
    return rc;
}

/* Combiner(ss_M, ss_X, ct_X, pk_X) (section 5.3). */
static void xwing_combiner(uint8_t ss[32], const uint8_t ss_M[32],
                           const uint8_t ss_X[32], const uint8_t ct_X[32],
                           const uint8_t pk_X[32])
{
    uint8_t buf[32 * 4 + sizeof XWING_LABEL];

    memcpy(buf, ss_M, 32);
    memcpy(buf + 32, ss_X, 32);
    memcpy(buf + 64, ct_X, 32);
    memcpy(buf + 96, pk_X, 32);
    memcpy(buf + 128, XWING_LABEL, sizeof XWING_LABEL);
    pqc_sha3_256(ss, buf, sizeof buf);
    pqc_memzero(buf, sizeof buf);
}

pqc_status_t pqc_xwing_keygen_derand(uint8_t *pk, uint8_t *sk,
                                      const uint8_t seed[32])
{
    uint8_t sk_M[MLKEM768_SK], sk_X[32];
    pqc_status_t rc;

    if (!pk || !sk || !seed)
        return PQC_ERROR_INVALID_ARGUMENT;

    rc = xwing_expand(seed, sk_M, pk, sk_X, pk + MLKEM768_PK);
    if (rc == PQC_OK)
        memmove(sk, seed, PQC_XWING_SK_BYTES);

    pqc_memzero(sk_M, sizeof sk_M);
    pqc_memzero(sk_X, sizeof sk_X);
    return rc;
}

pqc_status_t pqc_xwing_encaps_derand(uint8_t *ct, uint8_t *ss,
                                      const uint8_t *pk,
                                      const uint8_t eseed[64])
{
    uint8_t ss_M[32], ss_X[32];
    const uint8_t *pk_M = pk, *pk_X = pk + MLKEM768_PK;
    const uint8_t *ek_X = eseed + 32;
    pqc_status_t rc;

    if (!ct || !ss || !pk || !eseed)
        return PQC_ERROR_INVALID_ARGUMENT;

    /* ML-KEM-768.EncapsDerand(pk_M, eseed[0:32]), with the ek check. */
    rc = pqc_mlkem_encaps_derand(&PQC_MLKEM_768, ct, ss_M, pk_M, eseed);
    if (rc != PQC_OK) {
        pqc_memzero(ss, PQC_XWING_SS_BYTES);
        return rc;
    }

    /* ct_X = X25519(ek_X, BASE); ss_X = X25519(ek_X, pk_X) */
    x25519_scalarmult(ct + MLKEM768_CT, ek_X, X25519_BASE);
    x25519_scalarmult(ss_X, ek_X, pk_X);

    xwing_combiner(ss, ss_M, ss_X, ct + MLKEM768_CT, pk_X);

    pqc_memzero(ss_M, sizeof ss_M);
    pqc_memzero(ss_X, sizeof ss_X);
    return PQC_OK;
}

pqc_status_t pqc_xwing_decaps(uint8_t *ss, const uint8_t *ct,
                               const uint8_t *sk)
{
    uint8_t sk_M[MLKEM768_SK], sk_X[32], pk_X[32];
    uint8_t ss_M[32], ss_X[32];
    const uint8_t *ct_M = ct, *ct_X = ct + MLKEM768_CT;
    pqc_status_t rc;

    if (!ss || !ct || !sk)
        return PQC_ERROR_INVALID_ARGUMENT;

    rc = xwing_expand(sk, sk_M, NULL, sk_X, pk_X);
    if (rc == PQC_OK)
        rc = pqc_mlkem_decaps(&PQC_MLKEM_768, ss_M, ct_M, sk_M);
    if (rc == PQC_OK) {
        x25519_scalarmult(ss_X, sk_X, ct_X);
        xwing_combiner(ss, ss_M, ss_X, ct_X, pk_X);
    } else {
        pqc_memzero(ss, PQC_XWING_SS_BYTES);
    }

    pqc_memzero(sk_M, sizeof sk_M);
    pqc_memzero(sk_X, sizeof sk_X);
    pqc_memzero(ss_M, sizeof ss_M);
    pqc_memzero(ss_X, sizeof ss_X);
    return rc;
}

static pqc_status_t xwing_keygen(uint8_t *pk, uint8_t *sk)
{
    uint8_t seed[32];
    pqc_status_t rc;

    /* GenerateKeyPair() = GenerateKeyPairDerand(random(32)) */
    if (pqc_randombytes(seed, sizeof seed) != PQC_OK)
        return PQC_ERROR_RNG_FAILED;
    rc = pqc_xwing_keygen_derand(pk, sk, seed);
    pqc_memzero(seed, sizeof seed);
    return rc;
}

static pqc_status_t xwing_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk)
{
    uint8_t eseed[64];
    pqc_status_t rc;

    /* Encapsulate(pk) = EncapsulateDerand(pk, random(64)) */
    if (pqc_randombytes(eseed, sizeof eseed) != PQC_OK)
        return PQC_ERROR_RNG_FAILED;
    rc = pqc_xwing_encaps_derand(ct, ss, pk, eseed);
    pqc_memzero(eseed, sizeof eseed);
    return rc;
}

const pqc_kem_vtable_t pqc_xwing_vtable = {
    .algorithm_name     = PQC_KEM_XWING,
    .security_level     = PQC_SECURITY_LEVEL_3,
    .nist_standard      = "draft-connolly-cfrg-xwing-kem-11",
    .public_key_size    = PQC_XWING_PK_BYTES,
    .secret_key_size    = PQC_XWING_SK_BYTES,
    .ciphertext_size    = PQC_XWING_CT_BYTES,
    .shared_secret_size = PQC_XWING_SS_BYTES,
    .keygen = xwing_keygen,
    .encaps = xwing_encaps,
    .decaps = pqc_xwing_decaps,
};
