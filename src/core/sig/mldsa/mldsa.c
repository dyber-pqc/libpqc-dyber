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
/*  Registration                                                       */
/* ================================================================= */

static const pqc_sig_vtable_t mldsa_vtables[] = {
    {
        .algorithm_name     = "ML-DSA-44",
        .security_level     = PQC_SECURITY_LEVEL_2,
        .nist_standard      = "FIPS 204",
        .is_stateful        = 0,
        .public_key_size    = PQC_MLDSA44_PUBLICKEYBYTES,
        .secret_key_size    = PQC_MLDSA44_SECRETKEYBYTES,
        .max_signature_size = PQC_MLDSA44_SIGBYTES,
        .keygen             = mldsa44_keygen,
        .seed_size          = PQC_MLDSA_SEEDBYTES,
        .keygen_from_seed   = mldsa44_keygen_seed,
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
        .keygen             = mldsa65_keygen,
        .seed_size          = PQC_MLDSA_SEEDBYTES,
        .keygen_from_seed   = mldsa65_keygen_seed,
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
        .keygen             = mldsa87_keygen,
        .seed_size          = PQC_MLDSA_SEEDBYTES,
        .keygen_from_seed   = mldsa87_keygen_seed,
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
