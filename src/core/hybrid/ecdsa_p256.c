/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * ECDSA over NIST P-256 (FIPS 186-5).
 *
 * Deterministic nonce generation per RFC 6979 using HMAC-SHA-256.
 * Signature format: (r, s), each 32 bytes big-endian.
 */

#include <string.h>
#include <stdint.h>

#include "pqc/common.h"
#include "pqc/rand.h"
#include "core/common/hash/sha2.h"
#include "field_p256.h"
#include "core/common/ct_check.h"
#include "ecdsa_p256.h"

/* ------------------------------------------------------------------ */
/* RFC 6979 deterministic nonce generation                              */
/* ------------------------------------------------------------------ */

/*
 * Generates k deterministically from the private key and message hash.
 * Uses HMAC-SHA-256 as the internal HMAC.
 *
 * Input: x (private key scalar, 32 bytes), h1 (message hash, 32 bytes)
 * Output: k (nonce scalar, 32 bytes), guaranteed in [1, n-1]
 * Returns 0 on success, -1 if no candidate was accepted (not reachable
 * in practice: each candidate is rejected with probability 2^-32).
 */
static int rfc6979_generate_k(uint8_t k_out[32], const uint8_t x[32],
                                const uint8_t hash[32])
{
    uint8_t V[32], K[32];
    uint8_t data[32 + 1 + 32 + 32]; /* V || 0x00/0x01 || x || h1 */

    /*
     * bits2octets(hash): the hash as an integer, reduced mod n
     * (RFC 6979 section 2.3.4). The raw hash differs from this whenever
     * it is >= n.
     */
    uint8_t h1[32];
    p256_fe h_fe;
    p256_scalar_frombytes(h_fe, hash);
    p256_scalar_reduce(h_fe);
    p256_scalar_tobytes(h1, h_fe);

    /* Step b: V = 0x01 0x01 ... 0x01 (32 bytes) */
    memset(V, 0x01, 32);

    /* Step c: K = 0x00 0x00 ... 0x00 (32 bytes) */
    memset(K, 0x00, 32);

    /* Step d: K = HMAC_K(V || 0x00 || int2octets(x) || bits2octets(h1)) */
    memcpy(data, V, 32);
    data[32] = 0x00;
    memcpy(data + 33, x, 32);
    memcpy(data + 65, h1, 32);
    pqc_hmac_sha256(K, K, 32, data, 97);

    /* Step e: V = HMAC_K(V) */
    pqc_hmac_sha256(V, K, 32, V, 32);

    /* Step f: K = HMAC_K(V || 0x01 || int2octets(x) || bits2octets(h1)) */
    memcpy(data, V, 32);
    data[32] = 0x01;
    memcpy(data + 33, x, 32);
    memcpy(data + 65, h1, 32);
    pqc_hmac_sha256(K, K, 32, data, 97);

    /* Step g: V = HMAC_K(V) */
    pqc_hmac_sha256(V, K, 32, V, 32);

    /* Step h: Generate k candidates */
    for (int attempts = 0; attempts < 100; attempts++) {
        /* V = HMAC_K(V) */
        pqc_hmac_sha256(V, K, 32, V, 32);

        /* Check if V is a valid k (in [1, n-1]) */
        p256_fe k_fe;
        p256_scalar_frombytes(k_fe, V);

        /* Check 1 <= k < n. RFC 6979 section 3.2 step h.3 retries on
         * failure; whether this candidate was rejected is declassified
         * (it is discarded, and the next is independent of it), the
         * candidate itself is not. */
        int bad = p256_fe_is_zero(k_fe) | (p256_fe_cmp(k_fe, P256_N) >= 0);
        pqc_memzero(k_fe, sizeof(k_fe));
        PQC_CT_DECLASSIFY(&bad, sizeof bad);
        if (bad) goto retry;

        memcpy(k_out, V, 32);
        pqc_memzero(V, sizeof(V));
        pqc_memzero(K, sizeof(K));
        pqc_memzero(data, sizeof(data));
        return 0;

retry:
        /* K = HMAC_K(V || 0x00) */
        memcpy(data, V, 32);
        data[32] = 0x00;
        pqc_hmac_sha256(K, K, 32, data, 33);
        /* V = HMAC_K(V) */
        pqc_hmac_sha256(V, K, 32, V, 32);
    }

    /* Should not reach here with valid inputs */
    pqc_memzero(V, sizeof(V));
    pqc_memzero(K, sizeof(K));
    pqc_memzero(data, sizeof(data));
    return -1;
}

/* ------------------------------------------------------------------ */
/* Key generation                                                       */
/* ------------------------------------------------------------------ */

int ecdsa_p256_keygen(uint8_t pk[64], uint8_t sk[64])
{
    uint8_t scalar[32];
    pqc_status_t rc;

    /* Generate random scalar in [1, n-1] */
    do {
        rc = pqc_randombytes(scalar, 32);
        if (rc != PQC_OK) {
            pqc_memzero(scalar, sizeof(scalar));
            return (int)rc;
        }

        /* Reject 0 and >= n; see ecdh_p256_keygen() for why the outcome
         * may be declassified. */
        uint8_t z = 0;
        for (int i = 0; i < 32; i++) z |= scalar[i];
        p256_fe s_fe;
        p256_scalar_frombytes(s_fe, scalar);
        int bad = (z == 0) | (p256_fe_cmp(s_fe, P256_N) >= 0);
        pqc_memzero(s_fe, sizeof(s_fe));
        PQC_CT_DECLASSIFY(&bad, sizeof bad);
        if (bad) continue;

        break;
    } while (1);

    /* Compute public key: Q = scalar * G */
    p256_point Q;
    p256_point_scalar_mult_base(&Q, scalar);

    uint8_t x[32], y[32];
    p256_point_to_affine(x, y, &Q);

    /* pk = X || Y */
    memcpy(pk, x, 32);
    memcpy(pk + 32, y, 32);

    /* sk = scalar || X (private scalar + public x for RFC 6979) */
    memcpy(sk, scalar, 32);
    memcpy(sk + 32, x, 32);

    pqc_memzero(scalar, sizeof(scalar));

    return 0;
}

/* ------------------------------------------------------------------ */
/* Signing                                                              */
/* ------------------------------------------------------------------ */

int ecdsa_p256_sign(uint8_t sig[64], const uint8_t *msg, size_t msglen,
                     const uint8_t sk[64])
{
    /* Hash the message */
    uint8_t h[32];
    pqc_sha256(h, msg, msglen);

    const uint8_t *d = sk;  /* Private scalar */

    /* Secrets: d_fe, k_bytes, k_fe, k_inv, rd and s_fe before it is
     * released. All are wiped at `out`, whichever way the function ends. */
    p256_fe r_fe, k_fe, d_fe, h_fe;
    p256_fe rd, s_fe, k_inv;
    uint8_t k_bytes[32];
    int ret = -1;

    memset(k_fe, 0, sizeof(k_fe));
    memset(rd, 0, sizeof(rd));
    memset(s_fe, 0, sizeof(s_fe));
    memset(k_inv, 0, sizeof(k_inv));
    memset(k_bytes, 0, sizeof(k_bytes));

    /* The private scalar must be in [1, n-1] */
    p256_scalar_frombytes(d_fe, d);
    int out_of_range = p256_fe_is_zero(d_fe) | (p256_fe_cmp(d_fe, P256_N) >= 0);
    /* Only a malformed key fails this, and it is rejected outright. */
    PQC_CT_DECLASSIFY(&out_of_range, sizeof out_of_range);
    if (out_of_range)
        goto out;

    /* Generate deterministic k */
    if (rfc6979_generate_k(k_bytes, d, h) != 0)
        goto out;

    /* Compute R = k * G */
    p256_point R;
    p256_point_scalar_mult_base(&R, k_bytes);

    /* r = R.x mod n */
    uint8_t rx[32], ry[32];
    p256_point_to_affine(rx, ry, &R);

    p256_scalar_frombytes(r_fe, rx);

    /* Reduce r mod n (r_fe might be >= n since it's a field element mod p) */
    p256_scalar_reduce(r_fe);

    /* r is the first half of the signature. */
    PQC_CT_DECLASSIFY(r_fe, sizeof(p256_fe));

    /* Check r != 0 */
    if (p256_fe_is_zero(r_fe))
        goto out;

    /* s = k^{-1} * (h + r*d) mod n */
    p256_scalar_frombytes(k_fe, k_bytes);
    p256_scalar_frombytes(h_fe, h);
    p256_scalar_reduce(h_fe);   /* the hash as an integer, mod n */

    /* rd = r * d mod n */
    p256_scalar_mul(rd, r_fe, d_fe);

    /* h + r*d mod n */
    p256_scalar_add(s_fe, h_fe, rd);

    /* k^{-1} mod n */
    p256_scalar_inv(k_inv, k_fe);

    /* s = k_inv * (h + r*d) mod n */
    p256_scalar_mul(s_fe, k_inv, s_fe);

    /* s is the second half of the signature. */
    PQC_CT_DECLASSIFY(s_fe, sizeof(p256_fe));

    /* Check s != 0 */
    if (p256_fe_is_zero(s_fe))
        goto out;

    /* Encode signature: r || s, each 32 bytes big-endian */
    p256_scalar_tobytes(sig, r_fe);
    p256_scalar_tobytes(sig + 32, s_fe);
    ret = 0;

out:
    pqc_memzero(k_bytes, sizeof(k_bytes));
    pqc_memzero(k_fe, sizeof(k_fe));
    pqc_memzero(d_fe, sizeof(d_fe));
    pqc_memzero(k_inv, sizeof(k_inv));
    pqc_memzero(rd, sizeof(rd));
    pqc_memzero(s_fe, sizeof(s_fe));
    return ret;
}

/* ------------------------------------------------------------------ */
/* Verification                                                         */
/* ------------------------------------------------------------------ */

int ecdsa_p256_verify(const uint8_t *msg, size_t msglen,
                       const uint8_t sig[64], const uint8_t pk[64])
{
    /* Decode r and s */
    p256_fe r_fe, s_fe;
    p256_scalar_frombytes(r_fe, sig);
    p256_scalar_frombytes(s_fe, sig + 32);

    /* Check r, s in [1, n-1] */
    if (p256_fe_is_zero(r_fe) || p256_fe_is_zero(s_fe))
        return -1;
    if (p256_fe_cmp(r_fe, P256_N) >= 0 || p256_fe_cmp(s_fe, P256_N) >= 0)
        return -1;

    /* Hash the message */
    uint8_t h[32];
    pqc_sha256(h, msg, msglen);

    p256_fe h_fe;
    p256_scalar_frombytes(h_fe, h);
    p256_scalar_reduce(h_fe);

    /* w = s^{-1} mod n */
    p256_fe w;
    p256_scalar_inv(w, s_fe);

    /* u1 = h * w mod n */
    p256_fe u1;
    p256_scalar_mul(u1, h_fe, w);

    /* u2 = r * w mod n */
    p256_fe u2;
    p256_scalar_mul(u2, r_fe, w);

    /* Compute R = u1*G + u2*Q */
    uint8_t u1_bytes[32], u2_bytes[32];
    p256_scalar_tobytes(u1_bytes, u1);
    p256_scalar_tobytes(u2_bytes, u2);

    p256_point P1, P2, R;
    p256_point_scalar_mult_base(&P1, u1_bytes);

    /* Decode public key */
    uint8_t pk_uncompressed[65];
    pk_uncompressed[0] = 0x04;
    memcpy(pk_uncompressed + 1, pk, 64);
    p256_point Q;
    if (p256_point_decode(&Q, pk_uncompressed) != 0)
        return -1;

    p256_point_scalar_mult(&P2, u2_bytes, &Q);
    p256_point_add(&R, &P1, &P2);

    if (p256_point_is_zero(&R))
        return -1;

    /* v = R.x mod n */
    uint8_t rx[32], ry[32];
    p256_point_to_affine(rx, ry, &R);

    p256_fe v;
    p256_scalar_frombytes(v, rx);
    p256_scalar_reduce(v);

    /* Check v == r */
    if (p256_fe_cmp(v, r_fe) != 0)
        return -1;

    return 0;
}
