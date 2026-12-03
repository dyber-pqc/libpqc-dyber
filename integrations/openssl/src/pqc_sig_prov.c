/*
 * libpqc-dyber OpenSSL 3.x Provider — Signature Operations
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * OSSL_OP_SIGNATURE for every signature scheme. All of them sign the
 * message itself (ML-DSA and SLH-DSA in their "pure" form), so:
 *
 *   - EVP_PKEY_sign / EVP_PKEY_verify take the whole message as "tbs";
 *   - EVP_DigestSign* / EVP_DigestVerify* collect the message and sign it
 *     in one go, and refuse a digest name (no pre-hashing).
 *
 * The "context-string" parameter (octet string, at most 255 bytes) sets the
 * FIPS 204 / FIPS 205 context. Algorithms without one accept only an empty
 * context. ALGORITHM_ID returns the DER AlgorithmIdentifier for algorithms
 * with an OID, which is what X.509 / CMS signing needs.
 *
 * LMS / XMSS keys are signed with pqc_sig_sign_stateful under the key's
 * lock, so the one-time-signature index advances in the key object.
 */

#include "pqc_provider.h"

#include <openssl/core_names.h>
#include <openssl/params.h>

#define PQC_MAX_CTX_STRING 255

typedef struct {
    PQC_PROV_KEY  *key;       /* reference held */
    int            op;        /* 0 = unset, 1 = sign, 2 = verify */
    uint8_t        context[PQC_MAX_CTX_STRING];
    size_t         context_len;
    unsigned char *msg;       /* DigestSign/DigestVerify accumulator */
    size_t         msg_len;
    size_t         msg_alloc;
} PQC_SIG_CTX;

static void *pqc_sig_newctx(void *provctx, const char *propq)
{
    (void)provctx;
    (void)propq;
    return OPENSSL_zalloc(sizeof(PQC_SIG_CTX));
}

static void pqc_sig_freectx(void *vctx)
{
    PQC_SIG_CTX *ctx = (PQC_SIG_CTX *)vctx;

    if (ctx == NULL)
        return;
    pqc_prov_key_free(ctx->key);
    OPENSSL_clear_free(ctx->msg, ctx->msg_alloc);
    OPENSSL_cleanse(ctx->context, sizeof(ctx->context));
    OPENSSL_free(ctx);
}

static void *pqc_sig_dupctx(void *vctx)
{
    PQC_SIG_CTX *src = (PQC_SIG_CTX *)vctx;
    PQC_SIG_CTX *dst;

    if (src == NULL)
        return NULL;
    dst = OPENSSL_zalloc(sizeof(*dst));
    if (dst == NULL)
        return NULL;
    *dst = *src;
    dst->key = NULL;
    dst->msg = NULL;
    dst->msg_alloc = 0;
    if (src->key != NULL) {
        if (!pqc_prov_key_up_ref(src->key))
            goto err;
        dst->key = src->key;
    }
    if (src->msg != NULL) {
        dst->msg = OPENSSL_malloc(src->msg_alloc);
        if (dst->msg == NULL)
            goto err;
        memcpy(dst->msg, src->msg, src->msg_len);
        dst->msg_alloc = src->msg_alloc;
    }
    return dst;

err:
    pqc_sig_freectx(dst);
    return NULL;
}

/* ========================================================================== */
/* Context parameters                                                          */
/* ========================================================================== */

static int pqc_sig_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    PQC_SIG_CTX *ctx = (PQC_SIG_CTX *)vctx;
    const OSSL_PARAM *p;

    if (ctx == NULL)
        return 0;
    if (params == NULL)
        return 1;
    p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_CONTEXT_STRING);
    if (p != NULL) {
        void *buf = ctx->context;
        if (!OSSL_PARAM_get_octet_string(p, &buf, sizeof(ctx->context),
                                         &ctx->context_len)) {
            PQC_RAISE(PQC_R_INVALID_ARGUMENT,
                      "context string must be an octet string of at most %d bytes",
                      PQC_MAX_CTX_STRING);
            ctx->context_len = 0;
            return 0;
        }
    }
    return 1;
}

static const OSSL_PARAM *pqc_sig_settable_ctx_params(void *vctx, void *provctx)
{
    static const OSSL_PARAM settable[] = {
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, NULL, 0),
        OSSL_PARAM_END
    };
    (void)vctx;
    (void)provctx;
    return settable;
}

static int pqc_sig_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    PQC_SIG_CTX *ctx = (PQC_SIG_CTX *)vctx;
    OSSL_PARAM *p;

    if (ctx == NULL)
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_SIGNATURE_PARAM_ALGORITHM_ID);
    if (p != NULL) {
        /* AlgorithmIdentifier ::= SEQUENCE { OID } -- parameters absent */
        uint8_t der[2 + 16];
        size_t oid_len = 0;
        const uint8_t *oid;

        if (ctx->key == NULL
                || (oid = pqc_prov_oid_der(ctx->key->alg, &oid_len)) == NULL) {
            PQC_RAISE(PQC_R_NOT_SUPPORTED,
                      "no AlgorithmIdentifier: the algorithm has no OID");
            return 0;
        }
        der[0] = 0x30;
        der[1] = (uint8_t)oid_len;
        memcpy(der + 2, oid, oid_len);
        if (!OSSL_PARAM_set_octet_string(p, der, oid_len + 2))
            return 0;
    }
    return 1;
}

static const OSSL_PARAM *pqc_sig_gettable_ctx_params(void *vctx, void *provctx)
{
    static const OSSL_PARAM gettable[] = {
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_ALGORITHM_ID, NULL, 0),
        OSSL_PARAM_END
    };
    (void)vctx;
    (void)provctx;
    return gettable;
}

/* ========================================================================== */
/* Init / one-shot sign and verify                                             */
/* ========================================================================== */

static int pqc_sig_init(PQC_SIG_CTX *ctx, PQC_PROV_KEY *key, int op,
                        const OSSL_PARAM params[])
{
    if (ctx == NULL)
        return 0;
    if (key == NULL) {
        /* Re-init with the same key (OpenSSL 3.2+ allows NULL here). */
        if (ctx->key == NULL)
            return 0;
        key = ctx->key;
    }
    if (key->sig == NULL)
        return 0;
    if (op == 1 && !key->has_priv) {
        PQC_RAISE(PQC_R_MISSING_KEY, "%s signing needs a private key",
                  key->alg->name);
        return 0;
    }
    if (op == 2 && !key->has_pub) {
        PQC_RAISE(PQC_R_MISSING_KEY, "%s verification needs a public key",
                  key->alg->name);
        return 0;
    }
    if (key != ctx->key) {
        if (!pqc_prov_key_up_ref(key))
            return 0;
        pqc_prov_key_free(ctx->key);
        ctx->key = key;
    }
    ctx->op = op;
    ctx->msg_len = 0;
    ctx->context_len = 0;
    return pqc_sig_set_ctx_params(ctx, params);
}

static int pqc_sig_sign_init(void *vctx, void *vkey, const OSSL_PARAM params[])
{
    return pqc_sig_init((PQC_SIG_CTX *)vctx, (PQC_PROV_KEY *)vkey, 1, params);
}

static int pqc_sig_verify_init(void *vctx, void *vkey, const OSSL_PARAM params[])
{
    return pqc_sig_init((PQC_SIG_CTX *)vctx, (PQC_PROV_KEY *)vkey, 2, params);
}

static int pqc_sig_do_sign(PQC_SIG_CTX *ctx, unsigned char *sig, size_t *siglen,
                           size_t sigsize, const unsigned char *tbs, size_t tbslen)
{
    PQC_PROV_KEY *key;
    size_t max_sig;
    pqc_status_t rc;
    static const unsigned char empty[1] = { 0 };

    if (ctx == NULL || ctx->key == NULL || ctx->op != 1 || siglen == NULL)
        return 0;
    key = ctx->key;
    max_sig = pqc_sig_max_signature_size(key->sig);

    if (sig == NULL) {   /* size query */
        *siglen = max_sig;
        return 1;
    }
    if (sigsize < max_sig) {
        PQC_RAISE(PQC_R_BUFFER_TOO_SMALL, "%s signatures need %zu bytes",
                  key->alg->name, max_sig);
        return 0;
    }
    if (tbs == NULL)
        tbs = empty;   /* libpqc wants a non-NULL pointer even when empty */

    *siglen = max_sig;
    if (key->stateful) {
        if (ctx->context_len != 0) {
            PQC_RAISE(PQC_R_NOT_SUPPORTED, "%s has no context string",
                      key->alg->name);
            return 0;
        }
        if (!CRYPTO_THREAD_write_lock(key->lock))
            return 0;
        rc = pqc_sig_sign_stateful(key->sig, sig, siglen, tbs, tbslen, key->priv);
        CRYPTO_THREAD_unlock(key->lock);
    } else {
        rc = pqc_sig_sign_ctx(key->sig, sig, siglen, tbs, tbslen,
                              ctx->context, ctx->context_len, key->priv);
    }
    if (rc != PQC_OK) {
        PQC_RAISE(rc == PQC_ERROR_NOT_SUPPORTED ? PQC_R_NOT_SUPPORTED
                                                : PQC_R_OPERATION_FAILED,
                  "%s signing failed: %s", key->alg->name, pqc_status_string(rc));
        return 0;
    }
    return 1;
}

static int pqc_sig_do_verify(PQC_SIG_CTX *ctx, const unsigned char *sig,
                             size_t siglen, const unsigned char *tbs,
                             size_t tbslen)
{
    static const unsigned char empty[1] = { 0 };

    if (ctx == NULL || ctx->key == NULL || ctx->op != 2 || sig == NULL)
        return 0;
    if (tbs == NULL)
        tbs = empty;
    return pqc_sig_verify_ctx(ctx->key->sig, tbs, tbslen,
                              ctx->context, ctx->context_len,
                              sig, siglen, ctx->key->pub) == PQC_OK;
}

static int pqc_prov_sig_sign(void *vctx, unsigned char *sig, size_t *siglen,
                        size_t sigsize, const unsigned char *tbs, size_t tbslen)
{
    return pqc_sig_do_sign((PQC_SIG_CTX *)vctx, sig, siglen, sigsize, tbs, tbslen);
}

static int pqc_prov_sig_verify(void *vctx, const unsigned char *sig, size_t siglen,
                          const unsigned char *tbs, size_t tbslen)
{
    return pqc_sig_do_verify((PQC_SIG_CTX *)vctx, sig, siglen, tbs, tbslen);
}

/* ========================================================================== */
/* DigestSign / DigestVerify (message accumulation, no digest)                 */
/* ========================================================================== */

static int pqc_sig_check_md(const char *mdname)
{
    if (mdname != NULL && mdname[0] != '\0') {
        PQC_RAISE(PQC_R_NOT_SUPPORTED,
                  "these signatures sign the message itself; digest %s refused",
                  mdname);
        return 0;
    }
    return 1;
}

static int pqc_sig_digest_sign_init(void *vctx, const char *mdname, void *vkey,
                                    const OSSL_PARAM params[])
{
    return pqc_sig_check_md(mdname)
        && pqc_sig_init((PQC_SIG_CTX *)vctx, (PQC_PROV_KEY *)vkey, 1, params);
}

static int pqc_sig_digest_verify_init(void *vctx, const char *mdname, void *vkey,
                                      const OSSL_PARAM params[])
{
    return pqc_sig_check_md(mdname)
        && pqc_sig_init((PQC_SIG_CTX *)vctx, (PQC_PROV_KEY *)vkey, 2, params);
}

static int pqc_sig_digest_update(void *vctx, const unsigned char *data,
                                 size_t datalen)
{
    PQC_SIG_CTX *ctx = (PQC_SIG_CTX *)vctx;

    if (ctx == NULL || ctx->op == 0)
        return 0;
    if (datalen == 0)
        return 1;
    if (datalen > SIZE_MAX / 2 - ctx->msg_len)
        return 0;
    if (ctx->msg_len + datalen > ctx->msg_alloc) {
        size_t want = (ctx->msg_len + datalen) * 2;
        unsigned char *p;

        if (want < 1024)
            want = 1024;
        p = OPENSSL_clear_realloc(ctx->msg, ctx->msg_alloc, want);
        if (p == NULL)
            return 0;
        ctx->msg = p;
        ctx->msg_alloc = want;
    }
    memcpy(ctx->msg + ctx->msg_len, data, datalen);
    ctx->msg_len += datalen;
    return 1;
}

static int pqc_sig_digest_sign_final(void *vctx, unsigned char *sig,
                                     size_t *siglen, size_t sigsize)
{
    PQC_SIG_CTX *ctx = (PQC_SIG_CTX *)vctx;

    if (ctx == NULL)
        return 0;
    return pqc_sig_do_sign(ctx, sig, siglen, sigsize, ctx->msg, ctx->msg_len);
}

static int pqc_sig_digest_verify_final(void *vctx, const unsigned char *sig,
                                       size_t siglen)
{
    PQC_SIG_CTX *ctx = (PQC_SIG_CTX *)vctx;

    if (ctx == NULL)
        return 0;
    return pqc_sig_do_verify(ctx, sig, siglen, ctx->msg, ctx->msg_len);
}

static int pqc_sig_digest_sign(void *vctx, unsigned char *sig, size_t *siglen,
                               size_t sigsize, const unsigned char *tbs,
                               size_t tbslen)
{
    return pqc_sig_do_sign((PQC_SIG_CTX *)vctx, sig, siglen, sigsize, tbs, tbslen);
}

static int pqc_sig_digest_verify(void *vctx, const unsigned char *sig,
                                 size_t siglen, const unsigned char *tbs,
                                 size_t tbslen)
{
    return pqc_sig_do_verify((PQC_SIG_CTX *)vctx, sig, siglen, tbs, tbslen);
}

const OSSL_DISPATCH pqc_signature_dispatch[] = {
    { OSSL_FUNC_SIGNATURE_NEWCTX,               (void (*)(void))pqc_sig_newctx },
    { OSSL_FUNC_SIGNATURE_FREECTX,              (void (*)(void))pqc_sig_freectx },
    { OSSL_FUNC_SIGNATURE_DUPCTX,               (void (*)(void))pqc_sig_dupctx },
    { OSSL_FUNC_SIGNATURE_SIGN_INIT,            (void (*)(void))pqc_sig_sign_init },
    { OSSL_FUNC_SIGNATURE_SIGN,                 (void (*)(void))pqc_prov_sig_sign },
    { OSSL_FUNC_SIGNATURE_VERIFY_INIT,          (void (*)(void))pqc_sig_verify_init },
    { OSSL_FUNC_SIGNATURE_VERIFY,               (void (*)(void))pqc_prov_sig_verify },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT,     (void (*)(void))pqc_sig_digest_sign_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE,   (void (*)(void))pqc_sig_digest_update },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL,    (void (*)(void))pqc_sig_digest_sign_final },
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN,          (void (*)(void))pqc_sig_digest_sign },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT,   (void (*)(void))pqc_sig_digest_verify_init },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_UPDATE, (void (*)(void))pqc_sig_digest_update },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_FINAL,  (void (*)(void))pqc_sig_digest_verify_final },
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY,        (void (*)(void))pqc_sig_digest_verify },
    { OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS,       (void (*)(void))pqc_sig_get_ctx_params },
    { OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS,  (void (*)(void))pqc_sig_gettable_ctx_params },
    { OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS,       (void (*)(void))pqc_sig_set_ctx_params },
    { OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS,  (void (*)(void))pqc_sig_settable_ctx_params },
    { 0, NULL }
};
