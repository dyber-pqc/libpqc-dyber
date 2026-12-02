/*
 * libpqc-dyber OpenSSL 3.x Provider — KEM Operations
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * OSSL_OP_KEM for every KEM: EVP_PKEY_encapsulate / EVP_PKEY_decapsulate,
 * and openssl pkeyutl -encap / -decap (OpenSSL 3.5+).
 */

#include "pqc_provider.h"

#include <openssl/core_names.h>
#include <openssl/params.h>

typedef struct {
    PQC_PROV_KEY *key;   /* reference held */
    int           op;    /* 0 = unset, 1 = encapsulate, 2 = decapsulate */
} PQC_KEM_CTX;

static void *pqc_kem_newctx(void *provctx)
{
    (void)provctx;
    return OPENSSL_zalloc(sizeof(PQC_KEM_CTX));
}

static void pqc_kem_freectx(void *vctx)
{
    PQC_KEM_CTX *ctx = (PQC_KEM_CTX *)vctx;

    if (ctx == NULL)
        return;
    pqc_prov_key_free(ctx->key);
    OPENSSL_free(ctx);
}

static void *pqc_kem_dupctx(void *vctx)
{
    PQC_KEM_CTX *src = (PQC_KEM_CTX *)vctx;
    PQC_KEM_CTX *dst;

    if (src == NULL)
        return NULL;
    dst = OPENSSL_zalloc(sizeof(*dst));
    if (dst == NULL)
        return NULL;
    if (src->key != NULL && !pqc_prov_key_up_ref(src->key)) {
        OPENSSL_free(dst);
        return NULL;
    }
    dst->key = src->key;
    dst->op = src->op;
    return dst;
}

static int pqc_kem_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    (void)vctx;
    (void)params;
    return 1;
}

static int pqc_kem_init(PQC_KEM_CTX *ctx, PQC_PROV_KEY *key, int op,
                        const OSSL_PARAM params[])
{
    if (ctx == NULL || key == NULL || key->kem == NULL)
        return 0;
    if (op == 1 && !key->has_pub) {
        PQC_RAISE(PQC_R_MISSING_KEY, "%s encapsulation needs a public key",
                  key->alg->name);
        return 0;
    }
    if (op == 2 && !key->has_priv) {
        PQC_RAISE(PQC_R_MISSING_KEY, "%s decapsulation needs a private key",
                  key->alg->name);
        return 0;
    }
    if (!pqc_prov_key_up_ref(key))
        return 0;
    pqc_prov_key_free(ctx->key);
    ctx->key = key;
    ctx->op = op;
    return pqc_kem_set_ctx_params(ctx, params);
}

static int pqc_kem_encapsulate_init(void *vctx, void *vkey,
                                    const OSSL_PARAM params[])
{
    return pqc_kem_init((PQC_KEM_CTX *)vctx, (PQC_PROV_KEY *)vkey, 1, params);
}

static int pqc_kem_decapsulate_init(void *vctx, void *vkey,
                                    const OSSL_PARAM params[])
{
    return pqc_kem_init((PQC_KEM_CTX *)vctx, (PQC_PROV_KEY *)vkey, 2, params);
}

static int pqc_kem_encapsulate(void *vctx,
                               unsigned char *out, size_t *outlen,
                               unsigned char *secret, size_t *secretlen)
{
    PQC_KEM_CTX *ctx = (PQC_KEM_CTX *)vctx;
    size_t ct_size, ss_size;
    pqc_status_t rc;

    if (ctx == NULL || ctx->key == NULL || ctx->op != 1)
        return 0;
    ct_size = pqc_kem_ciphertext_size(ctx->key->kem);
    ss_size = pqc_kem_shared_secret_size(ctx->key->kem);

    if (out == NULL) {   /* size query */
        if (outlen == NULL && secretlen == NULL)
            return 0;
        if (outlen != NULL)
            *outlen = ct_size;
        if (secretlen != NULL)
            *secretlen = ss_size;
        return 1;
    }
    if (secret == NULL || outlen == NULL || secretlen == NULL)
        return 0;
    if (*outlen < ct_size || *secretlen < ss_size) {
        PQC_RAISE(PQC_R_BUFFER_TOO_SMALL,
                  "%s needs %zu ciphertext and %zu secret bytes",
                  ctx->key->alg->name, ct_size, ss_size);
        return 0;
    }
    rc = pqc_kem_encaps(ctx->key->kem, out, secret, ctx->key->pub);
    if (rc != PQC_OK) {
        PQC_RAISE(PQC_R_OPERATION_FAILED, "%s encapsulation failed: %s",
                  ctx->key->alg->name, pqc_status_string(rc));
        return 0;
    }
    *outlen = ct_size;
    *secretlen = ss_size;
    return 1;
}

static int pqc_kem_decapsulate(void *vctx,
                               unsigned char *out, size_t *outlen,
                               const unsigned char *in, size_t inlen)
{
    PQC_KEM_CTX *ctx = (PQC_KEM_CTX *)vctx;
    size_t ct_size, ss_size;
    pqc_status_t rc;

    if (ctx == NULL || ctx->key == NULL || ctx->op != 2 || outlen == NULL)
        return 0;
    ct_size = pqc_kem_ciphertext_size(ctx->key->kem);
    ss_size = pqc_kem_shared_secret_size(ctx->key->kem);

    if (out == NULL) {   /* size query */
        *outlen = ss_size;
        return 1;
    }
    if (*outlen < ss_size) {
        PQC_RAISE(PQC_R_BUFFER_TOO_SMALL, "%s needs %zu secret bytes",
                  ctx->key->alg->name, ss_size);
        return 0;
    }
    if (in == NULL || inlen != ct_size) {
        PQC_RAISE(PQC_R_INVALID_ARGUMENT,
                  "%s ciphertext must be %zu bytes, got %zu",
                  ctx->key->alg->name, ct_size, inlen);
        return 0;
    }
    rc = pqc_kem_decaps(ctx->key->kem, out, in, ctx->key->priv);
    if (rc != PQC_OK) {
        PQC_RAISE(PQC_R_OPERATION_FAILED, "%s decapsulation failed: %s",
                  ctx->key->alg->name, pqc_status_string(rc));
        return 0;
    }
    *outlen = ss_size;
    return 1;
}

static const OSSL_PARAM *pqc_kem_settable_ctx_params(void *vctx, void *provctx)
{
    static const OSSL_PARAM empty[] = { OSSL_PARAM_END };
    (void)vctx;
    (void)provctx;
    return empty;
}

static int pqc_kem_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    (void)vctx;
    (void)params;
    return 1;
}

static const OSSL_PARAM *pqc_kem_gettable_ctx_params(void *vctx, void *provctx)
{
    static const OSSL_PARAM empty[] = { OSSL_PARAM_END };
    (void)vctx;
    (void)provctx;
    return empty;
}

const OSSL_DISPATCH pqc_kem_dispatch[] = {
    { OSSL_FUNC_KEM_NEWCTX,              (void (*)(void))pqc_kem_newctx },
    { OSSL_FUNC_KEM_FREECTX,             (void (*)(void))pqc_kem_freectx },
    { OSSL_FUNC_KEM_DUPCTX,              (void (*)(void))pqc_kem_dupctx },
    { OSSL_FUNC_KEM_ENCAPSULATE_INIT,    (void (*)(void))pqc_kem_encapsulate_init },
    { OSSL_FUNC_KEM_ENCAPSULATE,         (void (*)(void))pqc_kem_encapsulate },
    { OSSL_FUNC_KEM_DECAPSULATE_INIT,    (void (*)(void))pqc_kem_decapsulate_init },
    { OSSL_FUNC_KEM_DECAPSULATE,         (void (*)(void))pqc_kem_decapsulate },
    { OSSL_FUNC_KEM_GET_CTX_PARAMS,      (void (*)(void))pqc_kem_get_ctx_params },
    { OSSL_FUNC_KEM_GETTABLE_CTX_PARAMS, (void (*)(void))pqc_kem_gettable_ctx_params },
    { OSSL_FUNC_KEM_SET_CTX_PARAMS,      (void (*)(void))pqc_kem_set_ctx_params },
    { OSSL_FUNC_KEM_SETTABLE_CTX_PARAMS, (void (*)(void))pqc_kem_settable_ctx_params },
    { 0, NULL }
};
