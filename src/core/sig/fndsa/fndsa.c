/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * FN-DSA-512 and FN-DSA-1024: Falcon round 3 (Falcon-512, Falcon-1024).
 * FIPS 206 is still a draft; this code will follow it when it is final.
 *
 * The arithmetic is the round 3 reference implementation (ref/, see
 * README.md), which is the same code for both degrees: logn is a run-time
 * argument. This file takes the place of the reference's nist.c and does
 * the same steps, in the same order and with the same calls to the RNG,
 * so the official KAT files can be regenerated from it
 * (tests/kat/test_kat_fndsa.c). The differences from nist.c:
 *
 *   - Signatures are detached, in the Falcon specification's compressed
 *     format (also what PQClean and liboqs produce):
 *         0x30 + logn | nonce (40 bytes) | compressed s2
 *     nist.c instead returns the NIST "signed message"
 *         len (2 bytes) | nonce | message | 0x20 + logn | compressed s2
 *     The two carry the same nonce and s2.
 *   - The size limit for compressed s2 is the Falcon API's
 *     FALCON_SIG_COMPRESSED_MAXSIZE, so the longest signature is 752
 *     bytes (FN-DSA-512) or 1462 bytes (FN-DSA-1024). nist.c allows 647
 *     and 1287 bytes of s2. Every official KAT signature fits both.
 *   - Temporary buffers are on the heap, not the stack (about 84 KB for
 *     signing), and are cleared before they are freed.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "pqc/common.h"
#include "pqc/algorithms.h"
#include "pqc/rand.h"
#include "core/sig/sig_internal.h"
#include "core/common/mem_internal.h"
#include "core/common/ct_check.h"

#include "ref/inner.h"

#define FNDSA_NONCELEN   40
#define FNDSA_SEEDLEN    48
#define FNDSA_MAX_N      1024

/* Encoded sizes, indexed by logn (9 or 10). */
#define FNDSA_PK_SIZE(logn)  ((logn) == 9 ? 897u : 1793u)
#define FNDSA_SK_SIZE(logn)  ((logn) == 9 ? 1281u : 2305u)
/* FALCON_SIG_COMPRESSED_MAXSIZE(logn) from the Falcon API (falcon.h). */
#define FNDSA_SIG_MAX_SIZE(logn) \
    ((((11u << (logn)) + (101u >> (10 - (logn))) + 7) >> 3) + 41)

/* Heap workspace for key generation and signing, sized for logn = 10. */
typedef struct {
    union {
        uint8_t b[72 * FNDSA_MAX_N];   /* sign_dyn: 72 * 2^logn bytes */
        uint64_t align_u64;
        fpr align_fpr;
    } tmp;
    int8_t f[FNDSA_MAX_N], g[FNDSA_MAX_N], F[FNDSA_MAX_N], G[FNDSA_MAX_N];
    uint16_t h[FNDSA_MAX_N];
    uint16_t hm[FNDSA_MAX_N];
    int16_t s2[FNDSA_MAX_N];
    uint8_t seed[FNDSA_SEEDLEN];
    inner_shake256_context sc;
} fndsa_work_t;

static fndsa_work_t *work_new(void)
{
    return (fndsa_work_t *)calloc(1, sizeof(fndsa_work_t));
}

static void work_free(fndsa_work_t *w)
{
    if (w) {
        pqc_memzero(w, sizeof *w);
        free(w);
    }
}

/* Seed a SHAKE256 context from fresh randomness, as nist.c does. */
static pqc_status_t seed_rng(fndsa_work_t *w)
{
    if (pqc_randombytes(w->seed, sizeof w->seed) != PQC_OK)
        return PQC_ERROR_RNG_FAILED;
    inner_shake256_init(&w->sc);
    inner_shake256_inject(&w->sc, w->seed, sizeof w->seed);
    inner_shake256_flip(&w->sc);
    return PQC_OK;
}

/* ------------------------------------------------------------------ */

static pqc_status_t fndsa_keygen(unsigned logn, uint8_t *pk, uint8_t *sk)
{
    const size_t pk_size = FNDSA_PK_SIZE(logn);
    const size_t sk_size = FNDSA_SK_SIZE(logn);
    fndsa_work_t *w = work_new();
    pqc_status_t rc;
    size_t u, v;

    if (!w)
        return PQC_ERROR_ALLOC;
    rc = seed_rng(w);
    if (rc != PQC_OK)
        goto out;
    Zf(keygen)(&w->sc, w->f, w->g, w->F, NULL, w->h, logn, w->tmp.b);
    /* ctgrind: h is the public key; modq_encode() branches on it. */
    PQC_CT_DECLASSIFY(w->h, sizeof(uint16_t) << logn);

    /* Secret key: 0x50 + logn | f | g | F. */
    rc = PQC_ERROR_INTERNAL;
    sk[0] = (uint8_t)(0x50 + logn);
    u = 1;
    v = Zf(trim_i8_encode)(sk + u, sk_size - u, w->f, logn,
                           Zf(max_fg_bits)[logn]);
    if (v == 0)
        goto out;
    u += v;
    v = Zf(trim_i8_encode)(sk + u, sk_size - u, w->g, logn,
                           Zf(max_fg_bits)[logn]);
    if (v == 0)
        goto out;
    u += v;
    v = Zf(trim_i8_encode)(sk + u, sk_size - u, w->F, logn,
                           Zf(max_FG_bits)[logn]);
    if (v == 0)
        goto out;
    u += v;
    if (u != sk_size)
        goto out;

    /* Public key: 0x00 + logn | h. */
    pk[0] = (uint8_t)logn;
    if (Zf(modq_encode)(pk + 1, pk_size - 1, w->h, logn) != pk_size - 1)
        goto out;
    rc = PQC_OK;

out:
    if (rc != PQC_OK)
        pqc_memzero(sk, sk_size);
    work_free(w);
    return rc;
}

static pqc_status_t fndsa_sign(unsigned logn, uint8_t *sig, size_t *siglen,
                               const uint8_t *msg, size_t msglen,
                               const uint8_t *sk)
{
    const size_t sk_size = FNDSA_SK_SIZE(logn);
    const size_t sig_max = FNDSA_SIG_MAX_SIZE(logn);
    fndsa_work_t *w;
    pqc_status_t rc;
    size_t u, v;

    *siglen = 0;
    if (sk[0] != 0x50 + logn)
        return PQC_ERROR_INVALID_KEY;
    w = work_new();
    if (!w)
        return PQC_ERROR_ALLOC;

    /* Decode f, g, F and recompute G. */
    rc = PQC_ERROR_INVALID_KEY;
    u = 1;
    v = Zf(trim_i8_decode)(w->f, logn, Zf(max_fg_bits)[logn],
                           sk + u, sk_size - u);
    if (v == 0)
        goto out;
    u += v;
    v = Zf(trim_i8_decode)(w->g, logn, Zf(max_fg_bits)[logn],
                           sk + u, sk_size - u);
    if (v == 0)
        goto out;
    u += v;
    v = Zf(trim_i8_decode)(w->F, logn, Zf(max_FG_bits)[logn],
                           sk + u, sk_size - u);
    if (v == 0)
        goto out;
    u += v;
    if (u != sk_size)
        goto out;
    if (!Zf(complete_private)(w->G, w->f, w->g, w->F, logn, w->tmp.b))
        goto out;

    /* Nonce, written straight into the signature. */
    if (pqc_randombytes(sig + 1, FNDSA_NONCELEN) != PQC_OK) {
        rc = PQC_ERROR_RNG_FAILED;
        goto out;
    }
    /*
     * ctgrind: the nonce is part of the signature, so hm, which
     * hash_to_point_vartime() samples by rejection, is public too (the
     * specification's HashToPoint is not constant-time either).
     */
    PQC_CT_DECLASSIFY(sig + 1, FNDSA_NONCELEN);

    /* hm = HashToPoint(nonce || message). */
    inner_shake256_init(&w->sc);
    inner_shake256_inject(&w->sc, sig + 1, FNDSA_NONCELEN);
    inner_shake256_inject(&w->sc, msg, msglen);
    inner_shake256_flip(&w->sc);
    Zf(hash_to_point_vartime)(&w->sc, w->hm, logn);

    /* Sample s2 with a fresh seed. */
    rc = seed_rng(w);
    if (rc != PQC_OK)
        goto out;
    Zf(sign_dyn)(w->s2, &w->sc, w->f, w->g, w->F, w->G, w->hm, logn,
                 w->tmp.b);
    /* ctgrind: s2 is the signature; comp_encode() branches on it. */
    PQC_CT_DECLASSIFY(w->s2, sizeof(int16_t) << logn);

    rc = PQC_ERROR_INTERNAL;
    v = Zf(comp_encode)(sig + 1 + FNDSA_NONCELEN,
                        sig_max - 1 - FNDSA_NONCELEN, w->s2, logn);
    if (v == 0)
        goto out;
    sig[0] = (uint8_t)(0x30 + logn);
    *siglen = 1 + FNDSA_NONCELEN + v;
    rc = PQC_OK;

out:
    if (rc != PQC_OK)
        pqc_memzero(sig, sig_max);
    work_free(w);
    return rc;
}

static pqc_status_t fndsa_verify(unsigned logn,
                                 const uint8_t *msg, size_t msglen,
                                 const uint8_t *sig, size_t siglen,
                                 const uint8_t *pk)
{
    const size_t pk_size = FNDSA_PK_SIZE(logn);
    union {
        uint8_t b[2 * FNDSA_MAX_N];
        uint64_t align_u64;
    } tmp;
    uint16_t h[FNDSA_MAX_N], hm[FNDSA_MAX_N];
    int16_t s2[FNDSA_MAX_N];
    inner_shake256_context sc;
    size_t s2_len;

    if (siglen < 2 + FNDSA_NONCELEN || siglen > FNDSA_SIG_MAX_SIZE(logn) ||
        sig[0] != 0x30 + logn)
        return PQC_ERROR_VERIFICATION_FAILED;
    if (pk[0] != logn ||
        Zf(modq_decode)(h, logn, pk + 1, pk_size - 1) != pk_size - 1)
        return PQC_ERROR_VERIFICATION_FAILED;
    Zf(to_ntt_monty)(h, logn);

    /* s2 must use every byte: no trailing data, no padding. */
    s2_len = siglen - 1 - FNDSA_NONCELEN;
    if (Zf(comp_decode)(s2, logn, sig + 1 + FNDSA_NONCELEN, s2_len) != s2_len)
        return PQC_ERROR_VERIFICATION_FAILED;

    inner_shake256_init(&sc);
    inner_shake256_inject(&sc, sig + 1, FNDSA_NONCELEN);
    inner_shake256_inject(&sc, msg, msglen);
    inner_shake256_flip(&sc);
    Zf(hash_to_point_vartime)(&sc, hm, logn);

    return Zf(verify_raw)(hm, s2, h, logn, tmp.b)
        ? PQC_OK : PQC_ERROR_VERIFICATION_FAILED;
}

/* ------------------------------------------------------------------ */

static pqc_status_t fndsa512_keygen(uint8_t *pk, uint8_t *sk)
{
    return fndsa_keygen(9, pk, sk);
}

static pqc_status_t fndsa512_sign(uint8_t *sig, size_t *siglen,
                                  const uint8_t *msg, size_t msglen,
                                  const uint8_t *sk)
{
    return fndsa_sign(9, sig, siglen, msg, msglen, sk);
}

static pqc_status_t fndsa512_verify(const uint8_t *msg, size_t msglen,
                                    const uint8_t *sig, size_t siglen,
                                    const uint8_t *pk)
{
    return fndsa_verify(9, msg, msglen, sig, siglen, pk);
}

static pqc_status_t fndsa1024_keygen(uint8_t *pk, uint8_t *sk)
{
    return fndsa_keygen(10, pk, sk);
}

static pqc_status_t fndsa1024_sign(uint8_t *sig, size_t *siglen,
                                   const uint8_t *msg, size_t msglen,
                                   const uint8_t *sk)
{
    return fndsa_sign(10, sig, siglen, msg, msglen, sk);
}

static pqc_status_t fndsa1024_verify(const uint8_t *msg, size_t msglen,
                                     const uint8_t *sig, size_t siglen,
                                     const uint8_t *pk)
{
    return fndsa_verify(10, msg, msglen, sig, siglen, pk);
}

static const pqc_sig_vtable_t fndsa512_vtable = {
    .algorithm_name     = PQC_SIG_FN_DSA_512,
    .security_level     = PQC_SECURITY_LEVEL_1,
    .nist_standard      = "Falcon round 3 (FIPS 206 pending)",
    .is_stateful        = 0,
    .public_key_size    = FNDSA_PK_SIZE(9),
    .secret_key_size    = FNDSA_SK_SIZE(9),
    .max_signature_size = FNDSA_SIG_MAX_SIZE(9),
    .keygen             = fndsa512_keygen,
    .sign               = fndsa512_sign,
    .verify             = fndsa512_verify,
    .sign_stateful      = NULL,
};

static const pqc_sig_vtable_t fndsa1024_vtable = {
    .algorithm_name     = PQC_SIG_FN_DSA_1024,
    .security_level     = PQC_SECURITY_LEVEL_5,
    .nist_standard      = "Falcon round 3 (FIPS 206 pending)",
    .is_stateful        = 0,
    .public_key_size    = FNDSA_PK_SIZE(10),
    .secret_key_size    = FNDSA_SK_SIZE(10),
    .max_signature_size = FNDSA_SIG_MAX_SIZE(10),
    .keygen             = fndsa1024_keygen,
    .sign               = fndsa1024_sign,
    .verify             = fndsa1024_verify,
    .sign_stateful      = NULL,
};

int pqc_sig_fndsa_register(void)
{
    int rc = 0;
    rc |= pqc_sig_add_vtable(&fndsa512_vtable);
    rc |= pqc_sig_add_vtable(&fndsa1024_vtable);
    return rc;
}
