/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * ECDH over NIST P-256.
 *
 * Key agreement using elliptic curve Diffie-Hellman on the NIST P-256
 * curve. ecdh_p256_shared_secret_x() returns the x-coordinate of the
 * shared point (the SP 800-56A / TLS 1.3 shared secret);
 * ecdh_p256_shared_secret() returns its SHA-256 hash, which is what the
 * library's own ML-KEM-1024+P256 combiner uses.
 */

#include <string.h>
#include <stdint.h>

#include "pqc/common.h"
#include "pqc/rand.h"
#include "core/common/hash/sha2.h"
#include "field_p256.h"
#include "core/common/ct_check.h"
#include "ecdh_p256.h"

/* ------------------------------------------------------------------ */
/* Key generation                                                       */
/* ------------------------------------------------------------------ */

int ecdh_p256_keygen(uint8_t pk[65], uint8_t sk[32])
{
    pqc_status_t rc;

    /* Generate random scalar in [1, n-1] */
    do {
        rc = pqc_randombytes(sk, 32);
        if (rc != PQC_OK) {
            pqc_memzero(sk, 32);
            return (int)rc;
        }

        /* Reject sk == 0 and sk >= n. Whether a candidate is rejected is
         * declassified -- a rejected candidate is discarded, and an
         * accepted one is uniform in [1, n-1] whatever was rejected
         * before it -- but the candidate itself is not. */
        uint8_t z = 0;
        for (int i = 0; i < 32; i++) z |= sk[i];
        p256_fe sk_fe;
        p256_scalar_frombytes(sk_fe, sk);
        int bad = (z == 0) | (p256_fe_cmp(sk_fe, P256_N) >= 0);
        pqc_memzero(sk_fe, sizeof(sk_fe));
        PQC_CT_DECLASSIFY(&bad, sizeof bad);
        if (bad) continue;

        break;
    } while (1);

    /* pk = sk * G */
    p256_point Q;
    p256_point_scalar_mult_base(&Q, sk);
    p256_point_encode(pk, &Q);

    return 0;
}

/* ------------------------------------------------------------------ */
/* Shared secret computation                                            */
/* ------------------------------------------------------------------ */

int ecdh_p256_shared_secret(uint8_t ss[32], const uint8_t pk[65],
                             const uint8_t sk[32])
{
    uint8_t x[32];

    if (ecdh_p256_shared_secret_x(x, pk, sk) != 0)
        return -1;

    /* Hash the x-coordinate to produce the shared secret */
    pqc_sha256(ss, x, 32);
    pqc_memzero(x, sizeof(x));
    return 0;
}

int ecdh_p256_public_key(uint8_t pk[65], const uint8_t sk[32])
{
    p256_fe sk_fe;
    p256_scalar_frombytes(sk_fe, sk);
    int out_of_range = p256_fe_is_zero(sk_fe) | (p256_fe_cmp(sk_fe, P256_N) >= 0);
    pqc_memzero(sk_fe, sizeof(sk_fe));
    /* Only a malformed key fails this, and it is rejected outright. */
    PQC_CT_DECLASSIFY(&out_of_range, sizeof out_of_range);
    if (out_of_range)
        return -1;

    p256_point Q;
    p256_point_scalar_mult_base(&Q, sk);
    p256_point_encode(pk, &Q);
    return 0;
}

int ecdh_p256_shared_secret_x(uint8_t ss[32], const uint8_t pk[65],
                              const uint8_t sk[32])
{
    /* Decode the peer's public key */
    p256_point P;
    if (p256_point_decode(&P, pk) != 0)
        return -1;

    /* The private scalar must be in [1, n-1] */
    p256_fe sk_fe;
    p256_scalar_frombytes(sk_fe, sk);
    int out_of_range = p256_fe_is_zero(sk_fe) | (p256_fe_cmp(sk_fe, P256_N) >= 0);
    pqc_memzero(sk_fe, sizeof(sk_fe));
    /* A key that fails this check is rejected outright; only a malformed
     * key fails it, so the outcome is public. */
    PQC_CT_DECLASSIFY(&out_of_range, sizeof out_of_range);
    if (out_of_range)
        return -1;

    /* Compute shared point: S = sk * P */
    p256_point S;
    p256_point_scalar_mult(&S, sk, &P);

    /* Check for point at infinity. P-256 has prime order and P was
     * validated as a curve point, so with sk in [1, n-1] this cannot
     * happen; the outcome reveals nothing about sk. */
    int at_infinity = p256_point_is_zero(&S);
    PQC_CT_DECLASSIFY(&at_infinity, sizeof at_infinity);
    if (at_infinity) {
        pqc_memzero(&S, sizeof(S));
        return -1;
    }

    /* The x-coordinate of the shared point, big-endian */
    uint8_t y[32];
    p256_point_to_affine(ss, y, &S);
    pqc_memzero(y, sizeof(y));
    pqc_memzero(&S, sizeof(S));     /* the shared point */

    return 0;
}
