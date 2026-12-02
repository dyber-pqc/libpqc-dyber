/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * ML-DSA (FIPS 204) - Module-Lattice-Based Digital Signature Algorithm.
 *
 * Key generation, signing and verification are mldsa-native v2.1.0
 * (mldsa-native/, unmodified; see README.md), whose C code is proved
 * memory- and type-safe with CBMC. This file maps the library's
 * interface onto it:
 *
 *   pqc_mldsa_keygen           ML-DSA.KeyGen (Algorithm 1)
 *   pqc_mldsa_keygen_internal  ML-DSA.KeyGen_internal(xi) (Algorithm 6)
 *   pqc_mldsa_sign             ML-DSA.Sign (Algorithm 2), hedged, with a
 *                              context string
 *   pqc_mldsa_verify           ML-DSA.Verify (Algorithm 3)
 *   pqc_mldsa_sign_internal    ML-DSA.Sign_internal(sk, M', rnd)
 *                              (Algorithm 7), M' = prefix || message
 *   pqc_mldsa_verify_internal  ML-DSA.Verify_internal (Algorithm 8)
 *   pqc_mldsa_sign_mu          Sign_internal with mu supplied by the caller
 *   pqc_mldsa_verify_mu        Verify_internal with mu supplied by the caller
 *
 * Until 0.4.0 this was an adaptation of the pq-crystals Dilithium
 * reference code. The outputs are the same: both reproduce the NIST ACVP
 * vectors.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "pqc/common.h"
#include "pqc/rand.h"
#include "core/common/hash/sha3.h"
#include "core/common/mem_internal.h"
#include "core/sig/sig_internal.h"
#include "core/sig/mldsa/mldsa.h"
#include "core/sig/mldsa/mldsa_params.h"
#include "core/sig/mldsa/mldsa_native_api.h"

/* ================================================================= */
/*  Parameter set definitions                                          */
/* ================================================================= */

const pqc_mldsa_params_t PQC_MLDSA_44 = {
    .name           = "ML-DSA-44",
    .k              = PQC_MLDSA44_K,
    .l              = PQC_MLDSA44_L,
    .eta            = PQC_MLDSA44_ETA,
    .tau            = PQC_MLDSA44_TAU,
    .beta           = PQC_MLDSA44_BETA,
    .gamma1         = PQC_MLDSA44_GAMMA1,
    .gamma2         = PQC_MLDSA44_GAMMA2,
    .omega          = PQC_MLDSA44_OMEGA,
    .ctilde_bytes   = PQC_MLDSA44_CTILDEBYTES,
    .polyz_packed   = PQC_MLDSA44_POLYZ_PACKEDBYTES,
    .polyw1_packed  = PQC_MLDSA44_POLYW1_PACKEDBYTES,
    .polyeta_packed = PQC_MLDSA44_POLYETA_PACKEDBYTES,
    .pk_bytes       = PQC_MLDSA44_PUBLICKEYBYTES,
    .sk_bytes       = PQC_MLDSA44_SECRETKEYBYTES,
    .sig_bytes      = PQC_MLDSA44_SIGBYTES,
};

const pqc_mldsa_params_t PQC_MLDSA_65 = {
    .name           = "ML-DSA-65",
    .k              = PQC_MLDSA65_K,
    .l              = PQC_MLDSA65_L,
    .eta            = PQC_MLDSA65_ETA,
    .tau            = PQC_MLDSA65_TAU,
    .beta           = PQC_MLDSA65_BETA,
    .gamma1         = PQC_MLDSA65_GAMMA1,
    .gamma2         = PQC_MLDSA65_GAMMA2,
    .omega          = PQC_MLDSA65_OMEGA,
    .ctilde_bytes   = PQC_MLDSA65_CTILDEBYTES,
    .polyz_packed   = PQC_MLDSA65_POLYZ_PACKEDBYTES,
    .polyw1_packed  = PQC_MLDSA65_POLYW1_PACKEDBYTES,
    .polyeta_packed = PQC_MLDSA65_POLYETA_PACKEDBYTES,
    .pk_bytes       = PQC_MLDSA65_PUBLICKEYBYTES,
    .sk_bytes       = PQC_MLDSA65_SECRETKEYBYTES,
    .sig_bytes      = PQC_MLDSA65_SIGBYTES,
};

const pqc_mldsa_params_t PQC_MLDSA_87 = {
    .name           = "ML-DSA-87",
    .k              = PQC_MLDSA87_K,
    .l              = PQC_MLDSA87_L,
    .eta            = PQC_MLDSA87_ETA,
    .tau            = PQC_MLDSA87_TAU,
    .beta           = PQC_MLDSA87_BETA,
    .gamma1         = PQC_MLDSA87_GAMMA1,
    .gamma2         = PQC_MLDSA87_GAMMA2,
    .omega          = PQC_MLDSA87_OMEGA,
    .ctilde_bytes   = PQC_MLDSA87_CTILDEBYTES,
    .polyz_packed   = PQC_MLDSA87_POLYZ_PACKEDBYTES,
    .polyw1_packed  = PQC_MLDSA87_POLYW1_PACKEDBYTES,
    .polyeta_packed = PQC_MLDSA87_POLYETA_PACKEDBYTES,
    .pk_bytes       = PQC_MLDSA87_PUBLICKEYBYTES,
    .sk_bytes       = PQC_MLDSA87_SECRETKEYBYTES,
    .sig_bytes      = PQC_MLDSA87_SIGBYTES,
};

/* The sizes the library advertises must be the ones mldsa-native uses. */
#if PQC_MLDSA44_PUBLICKEYBYTES != MLDSA44_PUBLICKEYBYTES ||   \
    PQC_MLDSA44_SECRETKEYBYTES != MLDSA44_SECRETKEYBYTES ||   \
    PQC_MLDSA44_SIGBYTES != MLDSA44_BYTES ||                  \
    PQC_MLDSA65_PUBLICKEYBYTES != MLDSA65_PUBLICKEYBYTES ||   \
    PQC_MLDSA65_SECRETKEYBYTES != MLDSA65_SECRETKEYBYTES ||   \
    PQC_MLDSA65_SIGBYTES != MLDSA65_BYTES ||                  \
    PQC_MLDSA87_PUBLICKEYBYTES != MLDSA87_PUBLICKEYBYTES ||   \
    PQC_MLDSA87_SECRETKEYBYTES != MLDSA87_SECRETKEYBYTES ||   \
    PQC_MLDSA87_SIGBYTES != MLDSA87_BYTES ||                  \
    PQC_MLDSA_SEEDBYTES != MLDSA_SEEDBYTES ||                 \
    PQC_MLDSA_CRHBYTES != MLDSA_CRHBYTES ||                   \
    PQC_MLDSA_TRBYTES != MLDSA_TRBYTES ||                     \
    PQC_MLDSA_RNDBYTES != MLDSA_RNDBYTES
#error "ML-DSA sizes differ between mldsa_params.h / mldsa.h and mldsa-native"
#endif

/* ================================================================= */
/*  Dispatch to the mldsa-native build for the parameter set           */
/* ================================================================= */

/* The parameter set is identified by the dimensions of A, so a copy of
 * one of the PQC_MLDSA_* structures selects the same code. */
static int mldsa_level(const pqc_mldsa_params_t *params)
{
    if (params->k == PQC_MLDSA44_K && params->l == PQC_MLDSA44_L) return 44;
    if (params->k == PQC_MLDSA65_K && params->l == PQC_MLDSA65_L) return 65;
    if (params->k == PQC_MLDSA87_K && params->l == PQC_MLDSA87_L) return 87;
    return 0;
}

/* rc = pqc_mldsa_native<level>_<fn>(args...), or return
 * PQC_ERROR_INVALID_ARGUMENT from the caller for an unknown parameter set. */
#define MLDSA_CALL(params, rc, fn, ...)                                    \
    switch (mldsa_level(params)) {                                         \
    case 44: (rc) = pqc_mldsa_native44_##fn(__VA_ARGS__); break;           \
    case 65: (rc) = pqc_mldsa_native65_##fn(__VA_ARGS__); break;           \
    case 87: (rc) = pqc_mldsa_native87_##fn(__VA_ARGS__); break;           \
    default: return PQC_ERROR_INVALID_ARGUMENT;                            \
    }

static pqc_status_t mldsa_status(int rc)
{
    switch (rc) {
    case 0:                     return PQC_OK;
    case MLD_ERR_RNG_FAIL:      return PQC_ERROR_RNG_FAILED;
    case MLD_ERR_INVALID_ARG:   return PQC_ERROR_INVALID_ARGUMENT;
    case MLD_ERR_OUT_OF_MEMORY: return PQC_ERROR_ALLOC;
    case MLD_ERR_INVALID_KEY:   return PQC_ERROR_INVALID_KEY;
    /* MLD_ERR_SIGN_ATTEMPTS_EXHAUSTED: every one of the thousands of
     * rejection-sampling attempts mldsa-native allows was rejected, which
     * FIPS 204 Appendix C puts far below any practical probability. */
    default:                    return PQC_ERROR_INTERNAL;
    }
}

/* ================================================================= */
/*  Key generation                                                     */
/* ================================================================= */

/*
 * ML-DSA.KeyGen: mldsa-native draws xi (32 bytes) from the library RNG and
 * runs KeyGen_internal(xi).
 */
pqc_status_t pqc_mldsa_keygen(const pqc_mldsa_params_t *params,
                               uint8_t *pk, uint8_t *sk)
{
    int rc;

    if (!params || !pk || !sk)
        return PQC_ERROR_INVALID_ARGUMENT;

    MLDSA_CALL(params, rc, keypair, pk, sk);
    return mldsa_status(rc);
}

pqc_status_t pqc_mldsa_keygen_internal(const pqc_mldsa_params_t *params,
                                        uint8_t *pk, uint8_t *sk,
                                        const uint8_t seed[PQC_MLDSA_SEEDBYTES])
{
    int rc;
    uint8_t xi[PQC_MLDSA_SEEDBYTES];

    if (!params || !pk || !sk || !seed)
        return PQC_ERROR_INVALID_ARGUMENT;

    /* Copy, so that seed may overlap pk or sk (pqc_sig_keygen_from_seed
     * allows it). */
    memcpy(xi, seed, sizeof xi);
    MLDSA_CALL(params, rc, keypair_internal, pk, sk, xi);
    pqc_memzero(xi, sizeof xi);
    return mldsa_status(rc);
}

/*
 * The public key belonging to an expanded secret key. mldsa-native also
 * checks the secret key for consistency (s1 and s2 in range, t0 and tr as
 * key generation would produce them). Used by the PKCS#8 decoder.
 */
pqc_status_t pqc_mldsa_pk_from_sk(const pqc_mldsa_params_t *params,
                                   uint8_t *pk, const uint8_t *sk)
{
    int rc;

    if (!params || !pk || !sk)
        return PQC_ERROR_INVALID_ARGUMENT;

    MLDSA_CALL(params, rc, pk_from_sk, pk, sk);
    return mldsa_status(rc);
}

/* ================================================================= */
/*  Signing                                                            */
/* ================================================================= */

/*
 * ML-DSA.Sign, hedged: mldsa-native formats M' = 0x00 || |ctx| || ctx || M
 * (the pure ML-DSA domain separation of FIPS 204 section 5.2), draws rnd
 * (32 bytes) from the library RNG and runs Sign_internal. A caller that
 * makes the RNG return zeros gets the deterministic variant.
 *
 * Until 0.3.0 this library computed mu = H(tr || M), i.e. it ran
 * ML-DSA.Sign_internal on the raw message. That is a different function
 * from ML-DSA.Sign: its signatures do not verify under any conformant
 * implementation, and it gave callers no way to bind a context string.
 */
pqc_status_t pqc_mldsa_sign(const pqc_mldsa_params_t *params,
                             uint8_t *sig, size_t *siglen,
                             const uint8_t *msg, size_t msglen,
                             const uint8_t *ctx, size_t ctxlen,
                             const uint8_t *sk)
{
    int rc;

    if (!params || !sig || !siglen || !msg || !sk)
        return PQC_ERROR_INVALID_ARGUMENT;
    if (ctxlen > PQC_MLDSA_MAX_CTX_BYTES || (ctxlen && !ctx))
        return PQC_ERROR_INVALID_ARGUMENT;

    MLDSA_CALL(params, rc, signature, sig, msg, msglen, ctx, ctxlen, sk);
    if (rc != 0)
        return mldsa_status(rc);
    *siglen = params->sig_bytes;
    return PQC_OK;
}

pqc_status_t pqc_mldsa_sign_internal(const pqc_mldsa_params_t *params,
                                      uint8_t *sig, size_t *siglen,
                                      const uint8_t *msg, size_t msglen,
                                      const uint8_t *prefix, size_t prefixlen,
                                      const uint8_t rnd[PQC_MLDSA_RNDBYTES],
                                      const uint8_t *sk)
{
    int rc;

    if (!params || !sig || !siglen || !rnd || !sk)
        return PQC_ERROR_INVALID_ARGUMENT;
    if ((msglen && !msg) || (prefixlen && !prefix))
        return PQC_ERROR_INVALID_ARGUMENT;

    MLDSA_CALL(params, rc, signature_internal, sig, msg, msglen, prefix,
               prefixlen, rnd, sk, 0);
    if (rc != 0)
        return mldsa_status(rc);
    *siglen = params->sig_bytes;
    return PQC_OK;
}

pqc_status_t pqc_mldsa_sign_mu(const pqc_mldsa_params_t *params,
                                uint8_t *sig, size_t *siglen,
                                const uint8_t mu[PQC_MLDSA_CRHBYTES],
                                const uint8_t rnd[PQC_MLDSA_RNDBYTES],
                                const uint8_t *sk)
{
    int rc;

    if (!params || !sig || !siglen || !mu || !sk)
        return PQC_ERROR_INVALID_ARGUMENT;

    if (rnd) {
        MLDSA_CALL(params, rc, signature_internal, sig, mu,
                   PQC_MLDSA_CRHBYTES, NULL, 0, rnd, sk, 1);
    } else {
        MLDSA_CALL(params, rc, signature_extmu, sig, mu, sk);
    }
    if (rc != 0)
        return mldsa_status(rc);
    *siglen = params->sig_bytes;
    return PQC_OK;
}

/* ================================================================= */
/*  Verification                                                       */
/* ================================================================= */

pqc_status_t pqc_mldsa_verify(const pqc_mldsa_params_t *params,
                               const uint8_t *msg, size_t msglen,
                               const uint8_t *ctx, size_t ctxlen,
                               const uint8_t *sig, size_t siglen,
                               const uint8_t *pk)
{
    int rc;

    if (!params || !msg || !sig || !pk)
        return PQC_ERROR_INVALID_ARGUMENT;
    /* FIPS 204 Algorithm 3, step 1: a context longer than 255 bytes is
     * not an error to report, it is a signature that does not verify. */
    if (ctxlen > PQC_MLDSA_MAX_CTX_BYTES || (ctxlen && !ctx))
        return PQC_ERROR_VERIFICATION_FAILED;
    if (siglen != params->sig_bytes)
        return PQC_ERROR_VERIFICATION_FAILED;

    MLDSA_CALL(params, rc, verify, sig, msg, msglen, ctx, ctxlen, pk);
    return rc == 0 ? PQC_OK : PQC_ERROR_VERIFICATION_FAILED;
}

pqc_status_t pqc_mldsa_verify_internal(const pqc_mldsa_params_t *params,
                                        const uint8_t *msg, size_t msglen,
                                        const uint8_t *prefix, size_t prefixlen,
                                        const uint8_t *sig, size_t siglen,
                                        const uint8_t *pk)
{
    int rc;

    if (!params || !sig || !pk)
        return PQC_ERROR_INVALID_ARGUMENT;
    if ((msglen && !msg) || (prefixlen && !prefix))
        return PQC_ERROR_INVALID_ARGUMENT;
    if (siglen != params->sig_bytes)
        return PQC_ERROR_VERIFICATION_FAILED;

    MLDSA_CALL(params, rc, verify_internal, sig, msg, msglen, prefix,
               prefixlen, pk, 0);
    return rc == 0 ? PQC_OK : PQC_ERROR_VERIFICATION_FAILED;
}

pqc_status_t pqc_mldsa_verify_mu(const pqc_mldsa_params_t *params,
                                  const uint8_t mu[PQC_MLDSA_CRHBYTES],
                                  const uint8_t *sig, size_t siglen,
                                  const uint8_t *pk)
{
    int rc;

    if (!params || !mu || !sig || !pk)
        return PQC_ERROR_INVALID_ARGUMENT;
    if (siglen != params->sig_bytes)
        return PQC_ERROR_VERIFICATION_FAILED;

    MLDSA_CALL(params, rc, verify_extmu, sig, mu, pk);
    return rc == 0 ? PQC_OK : PQC_ERROR_VERIFICATION_FAILED;
}

/* ================================================================= */
/*  Vtable wrappers for the unified signature API                      */
/* ================================================================= */

#define DEFINE_MLDSA_OPS(LVL)                                                  \
    static pqc_status_t mldsa##LVL##_keygen(uint8_t *pk, uint8_t *sk)          \
    {                                                                          \
        return pqc_mldsa_keygen(&PQC_MLDSA_##LVL, pk, sk);                     \
    }                                                                          \
    static pqc_status_t mldsa##LVL##_keygen_seed(uint8_t *pk, uint8_t *sk,     \
                                                 const uint8_t *seed)          \
    {                                                                          \
        return pqc_mldsa_keygen_internal(&PQC_MLDSA_##LVL, pk, sk, seed);      \
    }                                                                          \
    static pqc_status_t mldsa##LVL##_sign(uint8_t *sig, size_t *siglen,        \
                                          const uint8_t *msg, size_t msglen,   \
                                          const uint8_t *sk)                   \
    {                                                                          \
        return pqc_mldsa_sign(&PQC_MLDSA_##LVL, sig, siglen, msg, msglen,      \
                              NULL, 0, sk);                                    \
    }                                                                          \
    static pqc_status_t mldsa##LVL##_verify(const uint8_t *msg, size_t msglen, \
                                            const uint8_t *sig, size_t siglen, \
                                            const uint8_t *pk)                 \
    {                                                                          \
        return pqc_mldsa_verify(&PQC_MLDSA_##LVL, msg, msglen, NULL, 0,        \
                                sig, siglen, pk);                              \
    }                                                                          \
    static pqc_status_t mldsa##LVL##_sign_ctx(uint8_t *sig, size_t *siglen,    \
                                              const uint8_t *msg,              \
                                              size_t msglen,                   \
                                              const uint8_t *ctx,              \
                                              size_t ctxlen,                   \
                                              const uint8_t *sk)               \
    {                                                                          \
        return pqc_mldsa_sign(&PQC_MLDSA_##LVL, sig, siglen, msg, msglen,      \
                              ctx, ctxlen, sk);                                \
    }                                                                          \
    static pqc_status_t mldsa##LVL##_verify_ctx(const uint8_t *msg,            \
                                                size_t msglen,                 \
                                                const uint8_t *ctx,            \
                                                size_t ctxlen,                 \
                                                const uint8_t *sig,            \
                                                size_t siglen,                 \
                                                const uint8_t *pk)             \
    {                                                                          \
        return pqc_mldsa_verify(&PQC_MLDSA_##LVL, msg, msglen, ctx, ctxlen,    \
                                sig, siglen, pk);                              \
    }

DEFINE_MLDSA_OPS(44)
DEFINE_MLDSA_OPS(65)
DEFINE_MLDSA_OPS(87)

/* ================================================================= */
/*  HashML-DSA and external mu                                         */
/* ================================================================= */

/*
 * mu = H(tr || domain || IntegerToBytes(|ctx|, 1) || ctx || msg, 64)
 * (FIPS 204 Algorithm 7 step 6, with M' formatted as in Algorithms 2
 * and 4). domain is 0x00 for pure ML-DSA and 0x01 for HashML-DSA, whose
 * msg is OID || PH(M). Callers have checked ctxlen <= 255.
 */
static void mldsa_compute_mu(uint8_t mu[PQC_MLDSA_CRHBYTES],
                             const uint8_t tr[PQC_MLDSA_TRBYTES],
                             uint8_t domain,
                             const uint8_t *ctx, size_t ctxlen,
                             const uint8_t *msg, size_t msglen)
{
    pqc_shake256_ctx state;
    uint8_t prefix[2];

    prefix[0] = domain;
    prefix[1] = (uint8_t)ctxlen;

    pqc_shake256_init(&state);
    pqc_shake256_absorb(&state, tr, PQC_MLDSA_TRBYTES);
    pqc_shake256_absorb(&state, prefix, sizeof prefix);
    if (ctxlen)
        pqc_shake256_absorb(&state, ctx, ctxlen);
    pqc_shake256_absorb(&state, msg, msglen);
    pqc_shake256_finalize(&state);
    pqc_shake256_squeeze(&state, mu, PQC_MLDSA_CRHBYTES);
}

/* External mu for pure ML-DSA: mu from pk, M and ctx. */
pqc_status_t pqc_mldsa_compute_mu(const pqc_mldsa_params_t *params,
                                   uint8_t mu[PQC_MLDSA_CRHBYTES],
                                   const uint8_t *msg, size_t msglen,
                                   const uint8_t *ctx, size_t ctxlen,
                                   const uint8_t *pk)
{
    uint8_t tr[PQC_MLDSA_TRBYTES];

    if (!params || !mu || !msg || !pk)
        return PQC_ERROR_INVALID_ARGUMENT;
    if (ctxlen > PQC_MLDSA_MAX_CTX_BYTES || (ctxlen && !ctx))
        return PQC_ERROR_INVALID_ARGUMENT;
    /* tr = H(pk, 64) (FIPS 204 Algorithm 8 step 6), then step 7. */
    pqc_shake256(tr, PQC_MLDSA_TRBYTES, pk, params->pk_bytes);
    mldsa_compute_mu(mu, tr, 0x00, ctx, ctxlen, msg, msglen);
    return PQC_OK;
}

/* The HashML-DSA prefix 0x01 || |ctx| || ctx, written to buf; its length. */
static size_t mldsa_prehash_prefix(uint8_t buf[2 + PQC_MLDSA_MAX_CTX_BYTES],
                                   const uint8_t *ctx, size_t ctxlen)
{
    buf[0] = 0x01;
    buf[1] = (uint8_t)ctxlen;
    if (ctxlen)
        memcpy(buf + 2, ctx, ctxlen);
    return 2 + ctxlen;
}

/*
 * HashML-DSA.Sign (FIPS 204 Algorithm 4), hedged: Sign_internal on
 * M' = 0x01 || |ctx| || ctx || OID || PH(M), where oid_ph = OID || PH(M).
 * rnd is drawn from the library RNG, as pure signing does.
 */
pqc_status_t pqc_mldsa_sign_prehash(const pqc_mldsa_params_t *params,
                                     uint8_t *sig, size_t *siglen,
                                     const uint8_t *oid_ph, size_t oid_ph_len,
                                     const uint8_t *ctx, size_t ctxlen,
                                     const uint8_t *sk)
{
    uint8_t prefix[2 + PQC_MLDSA_MAX_CTX_BYTES];
    uint8_t rnd[PQC_MLDSA_RNDBYTES];
    size_t plen;
    pqc_status_t rc;

    if (!params || !sig || !siglen || !oid_ph || !sk)
        return PQC_ERROR_INVALID_ARGUMENT;
    if (ctxlen > PQC_MLDSA_MAX_CTX_BYTES || (ctxlen && !ctx))
        return PQC_ERROR_INVALID_ARGUMENT;

    plen = mldsa_prehash_prefix(prefix, ctx, ctxlen);
    rc = pqc_randombytes(rnd, sizeof rnd);
    if (rc == PQC_OK)
        rc = pqc_mldsa_sign_internal(params, sig, siglen, oid_ph, oid_ph_len,
                                     prefix, plen, rnd, sk);
    pqc_memzero(rnd, sizeof rnd);
    return rc;
}

/* HashML-DSA.Verify (FIPS 204 Algorithm 5). */
pqc_status_t pqc_mldsa_verify_prehash(const pqc_mldsa_params_t *params,
                                       const uint8_t *oid_ph, size_t oid_ph_len,
                                       const uint8_t *ctx, size_t ctxlen,
                                       const uint8_t *sig, size_t siglen,
                                       const uint8_t *pk)
{
    uint8_t prefix[2 + PQC_MLDSA_MAX_CTX_BYTES];
    size_t plen;

    if (!params || !oid_ph || !sig || !pk)
        return PQC_ERROR_INVALID_ARGUMENT;
    if (ctxlen > PQC_MLDSA_MAX_CTX_BYTES || (ctxlen && !ctx))
        return PQC_ERROR_VERIFICATION_FAILED;

    plen = mldsa_prehash_prefix(prefix, ctx, ctxlen);
    return pqc_mldsa_verify_internal(params, oid_ph, oid_ph_len, prefix, plen,
                                     sig, siglen, pk);
}

/* HashML-DSA and external mu, for each parameter set's vtable. */
#define MLDSA_EXTRA_OPS(name, params)                                        \
static pqc_status_t name##_sign_prehash(uint8_t *sig, size_t *siglen,       \
        const uint8_t *oid_ph, size_t oid_ph_len,                            \
        const uint8_t *ctx, size_t ctxlen, const uint8_t *sk)                \
{ return pqc_mldsa_sign_prehash(params, sig, siglen, oid_ph, oid_ph_len,     \
                                ctx, ctxlen, sk); }                          \
static pqc_status_t name##_verify_prehash(                                   \
        const uint8_t *oid_ph, size_t oid_ph_len,                            \
        const uint8_t *ctx, size_t ctxlen,                                   \
        const uint8_t *sig, size_t siglen, const uint8_t *pk)                \
{ return pqc_mldsa_verify_prehash(params, oid_ph, oid_ph_len, ctx, ctxlen,   \
                                  sig, siglen, pk); }                        \
static pqc_status_t name##_compute_mu(uint8_t *mu,                           \
        const uint8_t *msg, size_t msglen,                                   \
        const uint8_t *ctx, size_t ctxlen, const uint8_t *pk)                \
{ return pqc_mldsa_compute_mu(params, mu, msg, msglen, ctx, ctxlen, pk); }   \
static pqc_status_t name##_sign_mu(uint8_t *sig, size_t *siglen,             \
        const uint8_t *mu, const uint8_t *sk)                                \
{ return pqc_mldsa_sign_mu(params, sig, siglen, mu, NULL, sk); }             \
static pqc_status_t name##_verify_mu(const uint8_t *mu,                      \
        const uint8_t *sig, size_t siglen, const uint8_t *pk)                \
{ return pqc_mldsa_verify_mu(params, mu, sig, siglen, pk); }

MLDSA_EXTRA_OPS(mldsa44, &PQC_MLDSA_44)
MLDSA_EXTRA_OPS(mldsa65, &PQC_MLDSA_65)
MLDSA_EXTRA_OPS(mldsa87, &PQC_MLDSA_87)

#define MLDSA_EXTRA_VTABLE(name)                     \
        .sign_prehash       = name##_sign_prehash,   \
        .verify_prehash     = name##_verify_prehash, \
        .compute_mu         = name##_compute_mu,     \
        .sign_mu            = name##_sign_mu,        \
        .verify_mu          = name##_verify_mu

/* ================================================================= */
/*  Registration                                                       */
/* ================================================================= */

/* Stack the dispatcher wipes after keygen and signing: ML-DSA-87 signing
 * uses about 114 KiB (test_zeroize, docs/zeroization.md). */
#define MLDSA_STACK_WIPE PQC_STACK_WIPE_KIB(121)

static const pqc_sig_vtable_t mldsa_vtables[] = {
    {
        .algorithm_name     = "ML-DSA-44",
        .security_level     = PQC_SECURITY_LEVEL_2,
        .nist_standard      = "FIPS 204",
        .is_stateful        = 0,
        .public_key_size    = PQC_MLDSA44_PUBLICKEYBYTES,
        .secret_key_size    = PQC_MLDSA44_SECRETKEYBYTES,
        .max_signature_size = PQC_MLDSA44_SIGBYTES,
        .stack_wipe_bytes   = MLDSA_STACK_WIPE,
        .keygen             = mldsa44_keygen,
        .seed_size          = PQC_MLDSA_SEEDBYTES,
        .keygen_from_seed   = mldsa44_keygen_seed,
        MLDSA_EXTRA_VTABLE(mldsa44),
        .sign               = mldsa44_sign,
        .verify             = mldsa44_verify,
        .sign_stateful      = NULL,
        .sign_ctx           = mldsa44_sign_ctx,
        .verify_ctx         = mldsa44_verify_ctx,
    },
    {
        .algorithm_name     = "ML-DSA-65",
        .security_level     = PQC_SECURITY_LEVEL_3,
        .nist_standard      = "FIPS 204",
        .is_stateful        = 0,
        .public_key_size    = PQC_MLDSA65_PUBLICKEYBYTES,
        .secret_key_size    = PQC_MLDSA65_SECRETKEYBYTES,
        .max_signature_size = PQC_MLDSA65_SIGBYTES,
        .stack_wipe_bytes   = MLDSA_STACK_WIPE,
        .keygen             = mldsa65_keygen,
        .seed_size          = PQC_MLDSA_SEEDBYTES,
        .keygen_from_seed   = mldsa65_keygen_seed,
        MLDSA_EXTRA_VTABLE(mldsa65),
        .sign               = mldsa65_sign,
        .verify             = mldsa65_verify,
        .sign_stateful      = NULL,
        .sign_ctx           = mldsa65_sign_ctx,
        .verify_ctx         = mldsa65_verify_ctx,
    },
    {
        .algorithm_name     = "ML-DSA-87",
        .security_level     = PQC_SECURITY_LEVEL_5,
        .nist_standard      = "FIPS 204",
        .is_stateful        = 0,
        .public_key_size    = PQC_MLDSA87_PUBLICKEYBYTES,
        .secret_key_size    = PQC_MLDSA87_SECRETKEYBYTES,
        .max_signature_size = PQC_MLDSA87_SIGBYTES,
        .stack_wipe_bytes   = MLDSA_STACK_WIPE,
        .keygen             = mldsa87_keygen,
        .seed_size          = PQC_MLDSA_SEEDBYTES,
        .keygen_from_seed   = mldsa87_keygen_seed,
        MLDSA_EXTRA_VTABLE(mldsa87),
        .sign               = mldsa87_sign,
        .verify             = mldsa87_verify,
        .sign_stateful      = NULL,
        .sign_ctx           = mldsa87_sign_ctx,
        .verify_ctx         = mldsa87_verify_ctx,
    },
};

int pqc_sig_mldsa_register(void)
{
    unsigned int i;
    for (i = 0; i < sizeof(mldsa_vtables) / sizeof(mldsa_vtables[0]); ++i) {
        if (pqc_sig_add_vtable(&mldsa_vtables[i]) != 0)
            return -1;
    }
    return 0;
}
