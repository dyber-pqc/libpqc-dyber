/*
 * libpqc-dyber OpenSSL 3.x Provider — Key Management
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * OSSL_OP_KEYMGMT for every algorithm. OpenSSL tells a keymgmt nothing
 * about which algorithm it was fetched for, so the two entry points that
 * create keys from nothing (new and gen_init) are generated per algorithm;
 * everything else works from the key object, which carries its algorithm.
 *
 * Parameters: "pub" and "priv" (octet strings, the libpqc raw encodings)
 * for import / export / EVP_PKEY_fromdata / EVP_PKEY_todata, and
 * "encoded-pub-key" (the raw public key) for
 * EVP_PKEY_{get1,set1}_encoded_public_key.
 *
 * Stateful keys (LMS, XMSS): the private key holds the one-time-signature
 * index and changes on every signature. Duplicating or exporting it would
 * let two copies sign with the same index, so both are refused.
 */

#include "pqc_provider.h"

#include <openssl/core_names.h>
#include <openssl/params.h>

typedef struct {
    const PQC_PROV_ALG *alg;
    int selection;
} PQC_GEN_CTX;

/* ========================================================================== */
/* Generic functions                                                           */
/* ========================================================================== */

static void pqc_km_free(void *keydata)
{
    pqc_prov_key_free((PQC_PROV_KEY *)keydata);
}

static int pqc_km_has(const void *keydata, int selection)
{
    const PQC_PROV_KEY *key = (const PQC_PROV_KEY *)keydata;
    int ok = 1;

    if (key == NULL)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0)
        ok = ok && key->has_pub;
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0)
        ok = ok && key->has_priv;
    return ok;
}

static int pqc_km_match(const void *keydata1, const void *keydata2,
                        int selection)
{
    const PQC_PROV_KEY *k1 = (const PQC_PROV_KEY *)keydata1;
    const PQC_PROV_KEY *k2 = (const PQC_PROV_KEY *)keydata2;

    if (k1 == NULL || k2 == NULL || k1->alg != k2->alg)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return 1;   /* no domain parameters: same algorithm is a match */

    /* Compare public keys when both have one, else the private keys. */
    if (k1->has_pub && k2->has_pub)
        return memcmp(k1->pub, k2->pub, k1->pub_len) == 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0
            && k1->has_priv && k2->has_priv)
        return CRYPTO_memcmp(k1->priv, k2->priv, k1->priv_len) == 0;
    return 0;
}

static const OSSL_PARAM pqc_km_key_types[] = {
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM *pqc_km_imexport_types(int selection)
{
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return NULL;
    return pqc_km_key_types;
}

static int pqc_km_import(void *keydata, int selection, const OSSL_PARAM params[])
{
    PQC_PROV_KEY *key = (PQC_PROV_KEY *)keydata;
    const OSSL_PARAM *pp = NULL, *ps = NULL;
    const void *pub = NULL, *priv = NULL;
    size_t pub_len = 0, priv_len = 0;

    if (key == NULL)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return 1;

    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0)
        pp = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PUB_KEY);
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0)
        ps = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PRIV_KEY);
    if (pp != NULL && !OSSL_PARAM_get_octet_string_ptr(pp, &pub, &pub_len))
        return 0;
    if (ps != NULL && !OSSL_PARAM_get_octet_string_ptr(ps, &priv, &priv_len))
        return 0;
    if (pub == NULL && priv == NULL) {
        PQC_RAISE(PQC_R_MISSING_KEY, "no %s key material to import", key->alg->name);
        return 0;
    }
    return pqc_prov_key_set(key, pub, pub_len, priv, priv_len);
}

static int pqc_km_export(void *keydata, int selection,
                         OSSL_CALLBACK *param_cb, void *cbarg)
{
    PQC_PROV_KEY *key = (PQC_PROV_KEY *)keydata;
    OSSL_PARAM params[3];
    int n = 0;

    if (key == NULL || param_cb == NULL)
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 && key->has_priv) {
        if (key->stateful) {
            PQC_RAISE(PQC_R_STATEFUL_KEY,
                      "exporting a %s private key could reuse one-time keys",
                      key->alg->name);
            return 0;
        }
        params[n++] = OSSL_PARAM_construct_octet_string(
            OSSL_PKEY_PARAM_PRIV_KEY, key->priv, key->priv_len);
    }
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0 && key->has_pub)
        params[n++] = OSSL_PARAM_construct_octet_string(
            OSSL_PKEY_PARAM_PUB_KEY, key->pub, key->pub_len);
    params[n] = OSSL_PARAM_construct_end();
    return param_cb(params, cbarg);
}

static const OSSL_PARAM pqc_km_gettable[] = {
    OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
    OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_MANDATORY_DIGEST, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM *pqc_km_gettable_params(void *provctx)
{
    (void)provctx;
    return pqc_km_gettable;
}

static int pqc_km_get_params(void *keydata, OSSL_PARAM params[])
{
    PQC_PROV_KEY *key = (PQC_PROV_KEY *)keydata;
    OSSL_PARAM *p;

    if (key == NULL)
        return 0;

    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_BITS);
    if (p != NULL && !OSSL_PARAM_set_int(p, (int)(8 * key->pub_len)))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_SECURITY_BITS);
    if (p != NULL && !OSSL_PARAM_set_int(p, pqc_prov_security_bits(key)))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MAX_SIZE);
    if (p != NULL) {
        size_t max = key->kem != NULL ? pqc_kem_ciphertext_size(key->kem)
                                      : pqc_sig_max_signature_size(key->sig);
        if (!OSSL_PARAM_set_int(p, (int)max))
            return 0;
    }
    /* Signatures are over the message itself: OpenSSL must not pre-hash. */
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MANDATORY_DIGEST);
    if (p != NULL && key->sig != NULL && !OSSL_PARAM_set_utf8_string(p, ""))
        return 0;

    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY)) != NULL
            && key->has_pub
            && !OSSL_PARAM_set_octet_string(p, key->pub, key->pub_len))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PUB_KEY)) != NULL
            && key->has_pub
            && !OSSL_PARAM_set_octet_string(p, key->pub, key->pub_len))
        return 0;
    if ((p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PRIV_KEY)) != NULL
            && key->has_priv) {
        if (key->stateful) {
            PQC_RAISE(PQC_R_STATEFUL_KEY,
                      "reading a %s private key out could reuse one-time keys",
                      key->alg->name);
            return 0;
        }
        if (!OSSL_PARAM_set_octet_string(p, key->priv, key->priv_len))
            return 0;
    }
    return 1;
}

static const OSSL_PARAM pqc_km_settable[] = {
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM *pqc_km_settable_params(void *provctx)
{
    (void)provctx;
    return pqc_km_settable;
}

static int pqc_km_set_params(void *keydata, const OSSL_PARAM params[])
{
    PQC_PROV_KEY *key = (PQC_PROV_KEY *)keydata;
    const OSSL_PARAM *p;
    const void *pub = NULL;
    size_t len = 0;

    if (key == NULL)
        return 0;
    p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY);
    if (p == NULL)
        return 1;
    if (key->has_priv) {
        /* Replacing only the public half would break the key pair. */
        PQC_RAISE(PQC_R_INVALID_ARGUMENT,
                  "cannot set the public key of a %s key that has a private key",
                  key->alg->name);
        return 0;
    }
    if (!OSSL_PARAM_get_octet_string_ptr(p, &pub, &len))
        return 0;
    return pqc_prov_key_set(key, pub, len, NULL, 0);
}

static int pqc_km_validate(const void *keydata, int selection, int checktype)
{
    const PQC_PROV_KEY *key = (const PQC_PROV_KEY *)keydata;
    PQC_PROV_KEY *tmp;
    int ok;
    (void)checktype;

    if (!pqc_km_has(keydata, selection))
        return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != OSSL_KEYMGMT_SELECT_KEYPAIR
            || key->stateful)
        return 1;
    /* Re-run the consistency checks a fresh import would. */
    tmp = pqc_prov_key_new(key->alg);
    if (tmp == NULL)
        return 0;
    ok = pqc_prov_key_set(tmp, key->pub, key->pub_len, key->priv, key->priv_len);
    pqc_prov_key_free(tmp);
    return ok;
}

static void *pqc_km_load(const void *reference, size_t reference_sz)
{
    PQC_PROV_KEY *key = NULL;

    if (reference == NULL || reference_sz != sizeof(key))
        return NULL;
    /* The decoder hands over its reference to the key. */
    key = *(PQC_PROV_KEY *const *)reference;
    *(PQC_PROV_KEY **)reference = NULL;
    return key;
}

static void *pqc_km_dup(const void *keydata, int selection)
{
    const PQC_PROV_KEY *src = (const PQC_PROV_KEY *)keydata;
    PQC_PROV_KEY *dst;
    const uint8_t *pub = NULL, *priv = NULL;

    if (src == NULL)
        return NULL;
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 && src->has_priv) {
        if (src->stateful) {
            PQC_RAISE(PQC_R_STATEFUL_KEY,
                      "duplicating a %s private key could reuse one-time keys",
                      src->alg->name);
            return NULL;
        }
        priv = src->priv;
    }
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0 && src->has_pub)
        pub = src->pub;

    dst = pqc_prov_key_new(src->alg);
    if (dst == NULL)
        return NULL;
    if (pub != NULL || priv != NULL) {
        /* Copy verbatim: the source was checked when it was created. */
        if (pub != NULL && (dst->pub = OPENSSL_memdup(pub, src->pub_len)) == NULL)
            goto err;
        if (priv != NULL && (dst->priv = OPENSSL_memdup(priv, src->priv_len)) == NULL)
            goto err;
        dst->has_pub = pub != NULL;
        dst->has_priv = priv != NULL;
    }
    return dst;

err:
    pqc_prov_key_free(dst);
    return NULL;
}

/* ========================================================================== */
/* Key generation                                                              */
/* ========================================================================== */

static void *pqc_km_gen_init_common(const PQC_PROV_ALG *alg, int selection)
{
    PQC_GEN_CTX *gctx = OPENSSL_zalloc(sizeof(*gctx));

    if (gctx == NULL)
        return NULL;
    gctx->alg = alg;
    gctx->selection = selection;
    return gctx;
}

static int pqc_km_gen_set_params(void *genctx, const OSSL_PARAM params[])
{
    (void)genctx;
    (void)params;
    return 1;
}

static const OSSL_PARAM *pqc_km_gen_settable_params(void *genctx, void *provctx)
{
    static const OSSL_PARAM empty[] = { OSSL_PARAM_END };
    (void)genctx;
    (void)provctx;
    return empty;
}

static void *pqc_km_gen(void *genctx, OSSL_CALLBACK *cb, void *cbarg)
{
    PQC_GEN_CTX *gctx = (PQC_GEN_CTX *)genctx;
    PQC_PROV_KEY *key;
    pqc_status_t rc;
    (void)cb;
    (void)cbarg;

    if (gctx == NULL)
        return NULL;
    key = pqc_prov_key_new(gctx->alg);
    if (key == NULL)
        return NULL;
    /* Nothing to generate for a domain-parameters-only request. */
    if ((gctx->selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
        return key;

    key->pub = OPENSSL_malloc(key->pub_len);
    key->priv = OPENSSL_malloc(key->priv_len);
    if (key->pub == NULL || key->priv == NULL)
        goto err;
    rc = key->kem != NULL ? pqc_kem_keygen(key->kem, key->pub, key->priv)
                          : pqc_sig_keygen(key->sig, key->pub, key->priv);
    if (rc != PQC_OK) {
        PQC_RAISE(PQC_R_OPERATION_FAILED, "%s key generation failed: %s",
                  key->alg->name, pqc_status_string(rc));
        goto err;
    }
    key->has_pub = 1;
    key->has_priv = 1;
    return key;

err:
    pqc_prov_key_free(key);
    return NULL;
}

static void pqc_km_gen_cleanup(void *genctx)
{
    OPENSSL_free(genctx);
}

/* ========================================================================== */
/* Per-algorithm entry points and dispatch tables                              */
/* ========================================================================== */

#define PQC_KM_X(id, kind, name, names, codec, oid, sn)                          \
    static void *pqc_km_new_##id(void *provctx)                                  \
    {                                                                            \
        (void)provctx;                                                           \
        return pqc_prov_key_new(&pqc_prov_algs[PQC_ALG_##id]);                   \
    }                                                                            \
    static void *pqc_km_gen_init_##id(void *provctx, int selection,              \
                                      const OSSL_PARAM params[])                 \
    {                                                                            \
        void *g = pqc_km_gen_init_common(&pqc_prov_algs[PQC_ALG_##id], selection); \
        (void)provctx;                                                           \
        if (g != NULL && params != NULL && !pqc_km_gen_set_params(g, params)) {  \
            pqc_km_gen_cleanup(g);                                               \
            return NULL;                                                         \
        }                                                                        \
        return g;                                                                \
    }                                                                            \
    static const OSSL_DISPATCH pqc_km_fns_##id[] = {                             \
        { OSSL_FUNC_KEYMGMT_NEW,                 (void (*)(void))pqc_km_new_##id }, \
        { OSSL_FUNC_KEYMGMT_FREE,                (void (*)(void))pqc_km_free },  \
        { OSSL_FUNC_KEYMGMT_HAS,                 (void (*)(void))pqc_km_has },   \
        { OSSL_FUNC_KEYMGMT_MATCH,               (void (*)(void))pqc_km_match }, \
        { OSSL_FUNC_KEYMGMT_VALIDATE,            (void (*)(void))pqc_km_validate }, \
        { OSSL_FUNC_KEYMGMT_IMPORT,              (void (*)(void))pqc_km_import }, \
        { OSSL_FUNC_KEYMGMT_IMPORT_TYPES,        (void (*)(void))pqc_km_imexport_types }, \
        { OSSL_FUNC_KEYMGMT_EXPORT,              (void (*)(void))pqc_km_export }, \
        { OSSL_FUNC_KEYMGMT_EXPORT_TYPES,        (void (*)(void))pqc_km_imexport_types }, \
        { OSSL_FUNC_KEYMGMT_GET_PARAMS,          (void (*)(void))pqc_km_get_params }, \
        { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS,     (void (*)(void))pqc_km_gettable_params }, \
        { OSSL_FUNC_KEYMGMT_SET_PARAMS,          (void (*)(void))pqc_km_set_params }, \
        { OSSL_FUNC_KEYMGMT_SETTABLE_PARAMS,     (void (*)(void))pqc_km_settable_params }, \
        { OSSL_FUNC_KEYMGMT_GEN_INIT,            (void (*)(void))pqc_km_gen_init_##id }, \
        { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS,      (void (*)(void))pqc_km_gen_set_params }, \
        { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS, (void (*)(void))pqc_km_gen_settable_params }, \
        { OSSL_FUNC_KEYMGMT_GEN,                 (void (*)(void))pqc_km_gen },   \
        { OSSL_FUNC_KEYMGMT_GEN_CLEANUP,         (void (*)(void))pqc_km_gen_cleanup }, \
        { OSSL_FUNC_KEYMGMT_LOAD,                (void (*)(void))pqc_km_load },  \
        { OSSL_FUNC_KEYMGMT_DUP,                 (void (*)(void))pqc_km_dup },   \
        { 0, NULL }                                                              \
    };

PQC_PROV_ALG_LIST(PQC_KM_X)

#define PQC_KM_X_PTR(id, kind, name, names, codec, oid, sn) pqc_km_fns_##id,

const OSSL_DISPATCH *const pqc_keymgmt_dispatch[PQC_ALG_COUNT] = {
    PQC_PROV_ALG_LIST(PQC_KM_X_PTR)
};
