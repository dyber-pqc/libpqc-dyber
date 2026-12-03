/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Composite ML-DSA, RFC 10073 (published from
 * draft-ietf-lamps-pq-composite-sigs-19). Section numbers refer to the RFC.
 *
 * Provided (section 6):
 *
 *   MLDSA44-Ed25519-SHA512      Label COMPSIG-MLDSA44-Ed25519-SHA512
 *   MLDSA44-ECDSA-P256-SHA256   Label COMPSIG-MLDSA44-ECDSA-P256-SHA256
 *   MLDSA65-Ed25519-SHA512      Label COMPSIG-MLDSA65-Ed25519-SHA512
 *   MLDSA65-ECDSA-P256-SHA512   Label COMPSIG-MLDSA65-ECDSA-P256-SHA512
 *
 * RFC 10073 pairs ML-DSA-87 only with P-384, brainpoolP384r1, Ed448, P-521
 * and RSA, none of which this library implements, so there is no ML-DSA-87
 * composite here (and no standard ML-DSA-87 + P-256 composite exists).
 *
 * Signing (section 3.2):
 *
 *   M'       = Prefix || Label || len(ctx) || ctx || PH(M)
 *   mldsaSig = ML-DSA.Sign(mldsaSK, M', ctx = Label)    (pure, hedged)
 *   tradSig  = Trad.Sign(tradSK, M')
 *   s        = mldsaSig || tradSig
 *
 * Encodings (section 4), all raw concatenations:
 *
 *   pk = ML-DSA pk || Ed25519 pk (32)
 *                  || ECDSA point, uncompressed (65: 04 || X || Y)
 *   sk = ML-DSA seed xi (32) || Ed25519 private key (32)
 *                            || ECPrivateKey DER (RFC 5915, version 1,
 *                               namedCurve prime256v1, no publicKey: 51)
 *   s  = ML-DSA sig || Ed25519 sig (64)
 *                   || ECDSA Ecdsa-Sig-Value DER (RFC 3279, 8..72)
 *
 * ECDSA is ecdsa-with-SHA256 over M' with deterministic nonces (RFC 6979);
 * Ed25519 is pure Ed25519 over M'. The ML-DSA expanded key is regenerated
 * from the seed for every signature, as section 3.2 step 3 describes.
 */

#include "core/common/mem_internal.h"
#include <string.h>
#include <stddef.h>
#include <stdint.h>

#include "pqc/common.h"
#include "pqc/algorithms.h"
#include "pqc/rand.h"
#include "core/sig/sig_internal.h"
#include "core/sig/mldsa/mldsa.h"
#include "core/common/hash/sha2.h"

#include "ed25519.h"
#include "ecdsa_p256.h"
#include "ecdh_p256.h"
#include "std_hybrid.h"

struct pqc_composite_mldsa_params_s {
    const char *label;                 /* section 6 */
    const pqc_mldsa_params_t *mldsa;
    pqc_composite_trad_t trad;
    int ph_sha512;                     /* PH: 1 = SHA512, 0 = SHA256 */
};

const pqc_composite_mldsa_params_t PQC_COMPOSITE_MLDSA44_ED25519_SHA512 = {
    "COMPSIG-MLDSA44-Ed25519-SHA512", &PQC_MLDSA_44,
    PQC_COMPOSITE_TRAD_ED25519, 1
};
const pqc_composite_mldsa_params_t PQC_COMPOSITE_MLDSA44_ECDSA_P256_SHA256 = {
    "COMPSIG-MLDSA44-ECDSA-P256-SHA256", &PQC_MLDSA_44,
    PQC_COMPOSITE_TRAD_ECDSA_P256, 0
};
const pqc_composite_mldsa_params_t PQC_COMPOSITE_MLDSA65_ED25519_SHA512 = {
    "COMPSIG-MLDSA65-Ed25519-SHA512", &PQC_MLDSA_65,
    PQC_COMPOSITE_TRAD_ED25519, 1
};
const pqc_composite_mldsa_params_t PQC_COMPOSITE_MLDSA65_ECDSA_P256_SHA512 = {
    "COMPSIG-MLDSA65-ECDSA-P256-SHA512", &PQC_MLDSA_65,
    PQC_COMPOSITE_TRAD_ECDSA_P256, 1
};

/* "CompositeAlgorithmSignatures2025" (section 2.2) */
static const uint8_t COMPOSITE_PREFIX[32] = {
    0x43, 0x6f, 0x6d, 0x70, 0x6f, 0x73, 0x69, 0x74,
    0x65, 0x41, 0x6c, 0x67, 0x6f, 0x72, 0x69, 0x74,
    0x68, 0x6d, 0x53, 0x69, 0x67, 0x6e, 0x61, 0x74,
    0x75, 0x72, 0x65, 0x73, 0x32, 0x30, 0x32, 0x35,
};

/*
 * ECPrivateKey for P-256 without the optional publicKey (RFC 5915, as
 * section 4 requires): SEQUENCE { INTEGER 1, OCTET STRING (32 bytes),
 * [0] { OID 1.2.840.10045.3.1.7 } }. The scalar sits between the two.
 */
static const uint8_t EC_SK_HEAD[7] = {
    0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20
};
static const uint8_t EC_SK_TAIL[12] = {
    0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07
};
#define EC_SK_DER_BYTES (7 + 32 + 12)   /* 51 */

#define ED25519_PK  32
#define ED25519_SIG 64
#define P256_POINT  65
#define ECDSA_DER_MAX 72                /* 30 46 02 21 r(33) 02 21 s(33) */
#define MLDSA_SEED  32

static size_t trad_pk_bytes(const pqc_composite_mldsa_params_t *p)
{
    return p->trad == PQC_COMPOSITE_TRAD_ED25519 ? ED25519_PK : P256_POINT;
}

static size_t trad_sk_bytes(const pqc_composite_mldsa_params_t *p)
{
    return p->trad == PQC_COMPOSITE_TRAD_ED25519 ? 32 : EC_SK_DER_BYTES;
}

size_t pqc_composite_mldsa_pk_bytes(const pqc_composite_mldsa_params_t *p)
{
    return p->mldsa->pk_bytes + trad_pk_bytes(p);
}

size_t pqc_composite_mldsa_sk_bytes(const pqc_composite_mldsa_params_t *p)
{
    return MLDSA_SEED + trad_sk_bytes(p);
}

size_t pqc_composite_mldsa_max_sig_bytes(const pqc_composite_mldsa_params_t *p)
{
    return p->mldsa->sig_bytes +
           (p->trad == PQC_COMPOSITE_TRAD_ED25519 ? ED25519_SIG : ECDSA_DER_MAX);
}

/* ------------------------------------------------------------------ */
/* Ecdsa-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER } (RFC 3279), DER */
/* ------------------------------------------------------------------ */

/* Minimal DER INTEGER for a 32-byte big-endian non-negative value. */
static size_t der_put_uint256(uint8_t *out, const uint8_t v[32])
{
    size_t i = 0, n;
    while (i < 31 && v[i] == 0)
        i++;
    n = 32 - i;
    out[0] = 0x02;
    if (v[i] & 0x80) {
        out[1] = (uint8_t)(n + 1);
        out[2] = 0x00;
        memcpy(out + 3, v + i, n);
        return n + 3;
    }
    out[1] = (uint8_t)n;
    memcpy(out + 2, v + i, n);
    return n + 2;
}

static size_t ecdsa_sig_to_der(uint8_t *out, const uint8_t rs[64])
{
    uint8_t body[2 * 35];
    size_t len = der_put_uint256(body, rs);
    len += der_put_uint256(body + len, rs + 32);
    out[0] = 0x30;
    out[1] = (uint8_t)len;               /* at most 70: short form */
    memcpy(out + 2, body, len);
    return len + 2;
}

/* Strict DER INTEGER that fits in 32 bytes, non-negative. */
static int der_get_uint256(const uint8_t **pp, const uint8_t *end,
                           uint8_t v[32])
{
    const uint8_t *p = *pp;
    size_t n;

    if (end - p < 3 || p[0] != 0x02)
        return -1;
    n = p[1];
    p += 2;
    if (n == 0 || n > 33 || (size_t)(end - p) < n)
        return -1;
    if (p[0] & 0x80)
        return -1;                       /* negative */
    if (n > 1 && p[0] == 0x00 && !(p[1] & 0x80))
        return -1;                       /* not minimal */
    if (n == 33) {
        if (p[0] != 0x00)
            return -1;
        p++;
        n--;
    }
    memset(v, 0, 32);
    memcpy(v + 32 - n, p, n);
    *pp = p + n;
    return 0;
}

static int ecdsa_sig_from_der(uint8_t rs[64], const uint8_t *der, size_t len)
{
    const uint8_t *p = der, *end = der + len;

    if (len < 8 || len > ECDSA_DER_MAX || der[0] != 0x30 ||
        (size_t)der[1] != len - 2)
        return -1;
    p += 2;
    if (der_get_uint256(&p, end, rs) != 0 ||
        der_get_uint256(&p, end, rs + 32) != 0 || p != end)
        return -1;
    return 0;
}

/* ------------------------------------------------------------------ */
/* Message representative (section 3.2 step 2)                          */
/* ------------------------------------------------------------------ */

pqc_status_t pqc_composite_mldsa_message_rep(
    const pqc_composite_mldsa_params_t *p,
    uint8_t *out, size_t *outlen,
    const uint8_t *msg, size_t msglen,
    const uint8_t *ctx, size_t ctxlen)
{
    size_t lablen, off = 0;

    if (!p || !out || !outlen || (!msg && msglen) || (!ctx && ctxlen))
        return PQC_ERROR_INVALID_ARGUMENT;
    if (ctxlen > 255)
        return PQC_ERROR_INVALID_ARGUMENT;

    lablen = strlen(p->label);
    memcpy(out, COMPOSITE_PREFIX, sizeof COMPOSITE_PREFIX);
    off += sizeof COMPOSITE_PREFIX;
    memcpy(out + off, p->label, lablen);
    off += lablen;
    out[off++] = (uint8_t)ctxlen;
    if (ctxlen) {
        memcpy(out + off, ctx, ctxlen);
        off += ctxlen;
    }
    if (p->ph_sha512) {
        pqc_sha512(out + off, msg, msglen);
        off += 64;
    } else {
        pqc_sha256(out + off, msg, msglen);
        off += 32;
    }
    *outlen = off;
    return PQC_OK;
}

/* ------------------------------------------------------------------ */
/* Key generation (section 3.1)                                         */
/* ------------------------------------------------------------------ */

pqc_status_t pqc_composite_mldsa_keygen_derand(
    const pqc_composite_mldsa_params_t *p,
    uint8_t *pk, uint8_t *sk,
    const uint8_t mldsa_seed[32], const uint8_t trad_sk[32])
{
    uint8_t mldsa_sk[PQC_MLDSA87_SECRETKEYBYTES];
    uint8_t *tpk;
    pqc_status_t rc;

    if (!p || !pk || !sk || !mldsa_seed || !trad_sk)
        return PQC_ERROR_INVALID_ARGUMENT;

    tpk = pk + p->mldsa->pk_bytes;
    if (p->trad == PQC_COMPOSITE_TRAD_ED25519) {
        ed25519_public_key(tpk, trad_sk);
    } else if (ecdh_p256_public_key(tpk, trad_sk) != 0) {
        return PQC_ERROR_INVALID_KEY;
    }

    rc = pqc_mldsa_keygen_internal(p->mldsa, pk, mldsa_sk, mldsa_seed);
    pqc_memzero(mldsa_sk, sizeof mldsa_sk);
    if (rc != PQC_OK)
        return rc;

    memcpy(sk, mldsa_seed, MLDSA_SEED);
    if (p->trad == PQC_COMPOSITE_TRAD_ED25519) {
        memcpy(sk + MLDSA_SEED, trad_sk, 32);
    } else {
        uint8_t *d = sk + MLDSA_SEED;
        memcpy(d, EC_SK_HEAD, sizeof EC_SK_HEAD);
        memcpy(d + sizeof EC_SK_HEAD, trad_sk, 32);
        memcpy(d + sizeof EC_SK_HEAD + 32, EC_SK_TAIL, sizeof EC_SK_TAIL);
    }
    return PQC_OK;
}

static pqc_status_t composite_keygen(const pqc_composite_mldsa_params_t *p,
                                     uint8_t *pk, uint8_t *sk)
{
    uint8_t seed[MLDSA_SEED], tsk[32], point[P256_POINT];
    pqc_status_t rc;

    /* Fresh keys for both components (section 3.1). */
    if (pqc_randombytes(seed, sizeof seed) != PQC_OK)
        return PQC_ERROR_RNG_FAILED;
    if (p->trad == PQC_COMPOSITE_TRAD_ED25519)
        rc = pqc_randombytes(tsk, sizeof tsk) == PQC_OK ? PQC_OK
                                                        : PQC_ERROR_RNG_FAILED;
    else
        rc = ecdh_p256_keygen(point, tsk) == 0 ? PQC_OK : PQC_ERROR_RNG_FAILED;

    if (rc == PQC_OK)
        rc = pqc_composite_mldsa_keygen_derand(p, pk, sk, seed, tsk);

    pqc_memzero(seed, sizeof seed);
    pqc_memzero(tsk, sizeof tsk);
    return rc;
}

/* ------------------------------------------------------------------ */
/* Sign (section 3.2)                                                   */
/* ------------------------------------------------------------------ */

pqc_status_t pqc_composite_mldsa_sign(
    const pqc_composite_mldsa_params_t *p,
    uint8_t *sig, size_t *siglen,
    const uint8_t *msg, size_t msglen,
    const uint8_t *ctx, size_t ctxlen,
    const uint8_t *sk)
{
    uint8_t mprime[PQC_COMPOSITE_MAX_MPRIME_BYTES];
    uint8_t mldsa_pk[PQC_MLDSA87_PUBLICKEYBYTES];
    uint8_t mldsa_sk[PQC_MLDSA87_SECRETKEYBYTES];
    uint8_t ec_sk[64];
    size_t mlen = 0, mldsa_siglen = 0;
    const uint8_t *tsk;
    pqc_status_t rc;

    if (!p || !sig || !siglen || !sk)
        return PQC_ERROR_INVALID_ARGUMENT;

    /* 1-2. len(ctx) <= 255; M' */
    rc = pqc_composite_mldsa_message_rep(p, mprime, &mlen, msg, msglen,
                                         ctx, ctxlen);
    if (rc != PQC_OK)
        return rc;

    /* 3. (mldsaSeed, tradSK) = DeserializePrivateKey(sk); expand ML-DSA */
    tsk = sk + MLDSA_SEED;
    if (p->trad == PQC_COMPOSITE_TRAD_ECDSA_P256 &&
        (memcmp(tsk, EC_SK_HEAD, sizeof EC_SK_HEAD) != 0 ||
         memcmp(tsk + sizeof EC_SK_HEAD + 32, EC_SK_TAIL,
                sizeof EC_SK_TAIL) != 0))
        return PQC_ERROR_INVALID_KEY;

    rc = pqc_mldsa_keygen_internal(p->mldsa, mldsa_pk, mldsa_sk, sk);
    if (rc != PQC_OK)
        goto out;

    /* 4. mldsaSig = ML-DSA.Sign(mldsaSK, M', ctx = Label) */
    rc = pqc_mldsa_sign(p->mldsa, sig, &mldsa_siglen, mprime, mlen,
                        (const uint8_t *)p->label, strlen(p->label),
                        mldsa_sk);
    if (rc != PQC_OK)
        goto out;
    if (mldsa_siglen != p->mldsa->sig_bytes) {
        rc = PQC_ERROR_INTERNAL;
        goto out;
    }

    /*    tradSig = Trad.Sign(tradSK, M') */
    if (p->trad == PQC_COMPOSITE_TRAD_ED25519) {
        if (ed25519_sign(sig + mldsa_siglen, mprime, mlen, tsk) != 0) {
            rc = PQC_ERROR_INTERNAL;
            goto out;
        }
        *siglen = mldsa_siglen + ED25519_SIG;
    } else {
        uint8_t rs[64];
        /* ecdsa_p256_sign() reads the scalar from the first 32 bytes. */
        memset(ec_sk, 0, sizeof ec_sk);
        memcpy(ec_sk, tsk + sizeof EC_SK_HEAD, 32);
        if (ecdsa_p256_sign(rs, mprime, mlen, ec_sk) != 0) {
            rc = PQC_ERROR_INVALID_KEY;
            goto out;
        }
        *siglen = mldsa_siglen + ecdsa_sig_to_der(sig + mldsa_siglen, rs);
    }
    rc = PQC_OK;

out:
    /* 5. Either component failing fails the whole signature. */
    if (rc != PQC_OK)
        pqc_memzero(sig, pqc_composite_mldsa_max_sig_bytes(p));
    pqc_memzero(mldsa_sk, sizeof mldsa_sk);
    pqc_memzero(ec_sk, sizeof ec_sk);
    pqc_memzero(mprime, sizeof mprime);
    return rc;
}

/* ------------------------------------------------------------------ */
/* Verify (section 3.3)                                                 */
/* ------------------------------------------------------------------ */

pqc_status_t pqc_composite_mldsa_verify(
    const pqc_composite_mldsa_params_t *p,
    const uint8_t *msg, size_t msglen,
    const uint8_t *ctx, size_t ctxlen,
    const uint8_t *sig, size_t siglen,
    const uint8_t *pk)
{
    uint8_t mprime[PQC_COMPOSITE_MAX_MPRIME_BYTES];
    size_t mlen = 0, mldsa_sig = p ? p->mldsa->sig_bytes : 0;
    const uint8_t *tpk, *tsig;
    size_t tsiglen;

    if (!p || !sig || !pk || (!msg && msglen) || (!ctx && ctxlen))
        return PQC_ERROR_INVALID_ARGUMENT;

    /* 1. */
    if (ctxlen > 255)
        return PQC_ERROR_VERIFICATION_FAILED;

    /* 2. Deserialize; wrong lengths or encodings are invalid signatures. */
    if (siglen <= mldsa_sig)
        return PQC_ERROR_VERIFICATION_FAILED;
    tpk = pk + p->mldsa->pk_bytes;
    tsig = sig + mldsa_sig;
    tsiglen = siglen - mldsa_sig;
    if (p->trad == PQC_COMPOSITE_TRAD_ED25519) {
        if (tsiglen != ED25519_SIG)
            return PQC_ERROR_VERIFICATION_FAILED;
    } else {
        if (tsiglen > ECDSA_DER_MAX || tpk[0] != 0x04)
            return PQC_ERROR_VERIFICATION_FAILED;
    }

    /* 3. M' */
    if (pqc_composite_mldsa_message_rep(p, mprime, &mlen, msg, msglen,
                                        ctx, ctxlen) != PQC_OK)
        return PQC_ERROR_VERIFICATION_FAILED;

    /* 4. Both components must verify. */
    if (pqc_mldsa_verify(p->mldsa, mprime, mlen,
                         (const uint8_t *)p->label, strlen(p->label),
                         sig, mldsa_sig, pk) != PQC_OK)
        return PQC_ERROR_VERIFICATION_FAILED;

    if (p->trad == PQC_COMPOSITE_TRAD_ED25519) {
        if (ed25519_verify(mprime, mlen, tsig, tpk) != 0)
            return PQC_ERROR_VERIFICATION_FAILED;
    } else {
        uint8_t rs[64];
        if (ecdsa_sig_from_der(rs, tsig, tsiglen) != 0 ||
            ecdsa_p256_verify(mprime, mlen, rs, tpk + 1) != 0)
            return PQC_ERROR_VERIFICATION_FAILED;
    }
    return PQC_OK;
}

/* ------------------------------------------------------------------ */
/* Vtables                                                              */
/* ------------------------------------------------------------------ */

#define DEFINE_COMPOSITE(SUFFIX, PARAMS, NAME, LEVEL, PK, SK, SIG)             \
    static pqc_status_t SUFFIX##_keygen(uint8_t *pk, uint8_t *sk) {            \
        return composite_keygen(&PARAMS, pk, sk);                              \
    }                                                                          \
    static pqc_status_t SUFFIX##_sign_ctx(uint8_t *sig, size_t *siglen,        \
                                          const uint8_t *msg, size_t msglen,   \
                                          const uint8_t *ctx, size_t ctxlen,   \
                                          const uint8_t *sk) {                 \
        return pqc_composite_mldsa_sign(&PARAMS, sig, siglen, msg, msglen,     \
                                        ctx, ctxlen, sk);                      \
    }                                                                          \
    static pqc_status_t SUFFIX##_verify_ctx(const uint8_t *msg, size_t msglen, \
                                            const uint8_t *ctx, size_t ctxlen, \
                                            const uint8_t *sig, size_t siglen, \
                                            const uint8_t *pk) {               \
        return pqc_composite_mldsa_verify(&PARAMS, msg, msglen, ctx, ctxlen,   \
                                          sig, siglen, pk);                    \
    }                                                                          \
    static pqc_status_t SUFFIX##_sign(uint8_t *sig, size_t *siglen,            \
                                      const uint8_t *msg, size_t msglen,       \
                                      const uint8_t *sk) {                     \
        return SUFFIX##_sign_ctx(sig, siglen, msg, msglen, NULL, 0, sk);       \
    }                                                                          \
    static pqc_status_t SUFFIX##_verify(const uint8_t *msg, size_t msglen,     \
                                        const uint8_t *sig, size_t siglen,     \
                                        const uint8_t *pk) {                   \
        return SUFFIX##_verify_ctx(msg, msglen, NULL, 0, sig, siglen, pk);     \
    }                                                                          \
    const pqc_sig_vtable_t pqc_composite_##SUFFIX##_vtable = {                 \
        .algorithm_name     = NAME,                                            \
        .security_level     = PQC_SECURITY_LEVEL_##LEVEL,                      \
        .nist_standard      = "RFC 10073 (Composite ML-DSA)",                  \
        .is_stateful        = 0,                                               \
        .public_key_size    = PK,                                              \
        .secret_key_size    = SK,                                              \
        .max_signature_size = SIG,                                             \
        .keygen     = SUFFIX##_keygen,                                         \
        .sign       = SUFFIX##_sign,                                           \
        .verify     = SUFFIX##_verify,                                         \
        .sign_stateful = NULL,                                                 \
        .sign_ctx   = SUFFIX##_sign_ctx,                                       \
        .verify_ctx = SUFFIX##_verify_ctx,                                     \
        .stack_wipe_bytes = PQC_STACK_WIPE_KIB(121),                           \
    };

/* Sizes: RFC 10073 Appendix A (the ECDSA signature sizes are maximums). */
DEFINE_COMPOSITE(mldsa44_ed25519, PQC_COMPOSITE_MLDSA44_ED25519_SHA512,
                 PQC_SIG_MLDSA44_ED25519_SHA512, 2,
                 PQC_MLDSA44_PUBLICKEYBYTES + ED25519_PK,
                 MLDSA_SEED + 32,
                 PQC_MLDSA44_SIGBYTES + ED25519_SIG)
DEFINE_COMPOSITE(mldsa44_ecdsa_p256, PQC_COMPOSITE_MLDSA44_ECDSA_P256_SHA256,
                 PQC_SIG_MLDSA44_ECDSA_P256_SHA256, 2,
                 PQC_MLDSA44_PUBLICKEYBYTES + P256_POINT,
                 MLDSA_SEED + EC_SK_DER_BYTES,
                 PQC_MLDSA44_SIGBYTES + ECDSA_DER_MAX)
DEFINE_COMPOSITE(mldsa65_ed25519, PQC_COMPOSITE_MLDSA65_ED25519_SHA512,
                 PQC_SIG_MLDSA65_ED25519_SHA512, 3,
                 PQC_MLDSA65_PUBLICKEYBYTES + ED25519_PK,
                 MLDSA_SEED + 32,
                 PQC_MLDSA65_SIGBYTES + ED25519_SIG)
DEFINE_COMPOSITE(mldsa65_ecdsa_p256, PQC_COMPOSITE_MLDSA65_ECDSA_P256_SHA512,
                 PQC_SIG_MLDSA65_ECDSA_P256_SHA512, 3,
                 PQC_MLDSA65_PUBLICKEYBYTES + P256_POINT,
                 MLDSA_SEED + EC_SK_DER_BYTES,
                 PQC_MLDSA65_SIGBYTES + ECDSA_DER_MAX)
