/*
 * libpqc-dyber OpenSSL 3.x Provider — Entry Point, Algorithm Tables, Keys
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Exposes the libpqc-dyber KEMs and signature schemes through OpenSSL's
 * EVP API (keymgmt, KEM and signature operations) and, for ML-KEM, ML-DSA
 * and SLH-DSA, SubjectPublicKeyInfo / PKCS#8 encoders and decoders so the
 * openssl command line can write and read their keys.
 *
 * The algorithm tables are built when the provider loads, from the
 * algorithms this build of libpqc actually provides: an algorithm compiled
 * out, or one the library marks experimental, is not advertised.
 */

#include "pqc_provider.h"

#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/crypto.h>

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

/* ========================================================================== */
/* Algorithm descriptors                                                       */
/* ========================================================================== */

#define PQC_PROV_X_DESC(id, kind, name, names, codec, oid, sn) \
    { name, names, PQC_PROV_##kind, PQC_CODEC_##codec, oid, sn,  \
      "libpqc-dyber " name " implementation" },

const PQC_PROV_ALG pqc_prov_algs[PQC_ALG_COUNT] = {
    PQC_PROV_ALG_LIST(PQC_PROV_X_DESC)
};

/* DER encodings of the OIDs, filled in once at load. */
static uint8_t s_oid_der[PQC_ALG_COUNT][16];
static size_t  s_oid_der_len[PQC_ALG_COUNT];

static size_t oid_to_der(const char *dotted, uint8_t *out, size_t outsz)
{
    unsigned long arcs[16];
    size_t n = 0, len = 0;
    const char *p = dotted;

    while (*p != '\0' && n < 16) {
        unsigned long v = 0;
        if (*p < '0' || *p > '9')
            return 0;
        while (*p >= '0' && *p <= '9')
            v = v * 10 + (unsigned long)(*p++ - '0');
        arcs[n++] = v;
        if (*p == '.')
            p++;
    }
    if (n < 2 || *p != '\0')
        return 0;

    /* tag and length are written last; content starts at out[2]. The
     * first content arc combines the first two OID arcs. */
    for (size_t i = 1; i < n; i++) {
        unsigned long v = (i == 1) ? arcs[0] * 40 + arcs[1] : arcs[i];
        uint8_t tmp[10];
        size_t t = 0;
        do {
            tmp[t++] = (uint8_t)(v & 0x7f);
            v >>= 7;
        } while (v != 0);
        if (2 + len + t > outsz)
            return 0;
        while (t > 0) {
            t--;
            out[2 + len++] = (uint8_t)(tmp[t] | (t > 0 ? 0x80 : 0x00));
        }
    }
    if (len > 127)
        return 0;
    out[0] = 0x06;
    out[1] = (uint8_t)len;
    return len + 2;
}

const uint8_t *pqc_prov_oid_der(const PQC_PROV_ALG *alg, size_t *len)
{
    size_t i = pqc_prov_alg_index(alg);
    if (alg->oid == NULL || s_oid_der_len[i] == 0)
        return NULL;
    *len = s_oid_der_len[i];
    return s_oid_der[i];
}

/* ========================================================================== */
/* Errors                                                                      */
/* ========================================================================== */

static const OSSL_CORE_HANDLE *s_handle;
static OSSL_FUNC_core_new_error_fn       *c_new_error;
static OSSL_FUNC_core_set_error_debug_fn *c_set_error_debug;
static OSSL_FUNC_core_vset_error_fn      *c_vset_error;

OSSL_FUNC_BIO_read_ex_fn  *pqc_core_bio_read_ex;
OSSL_FUNC_BIO_write_ex_fn *pqc_core_bio_write_ex;

void pqc_prov_raise(const PQC_PROV_CTX *ctx, int reason, const char *fmt, ...)
{
    va_list ap;
    const OSSL_CORE_HANDLE *h = (ctx != NULL) ? ctx->handle : s_handle;

    if (c_new_error == NULL || c_vset_error == NULL || h == NULL)
        return;
    c_new_error(h);
    if (c_set_error_debug != NULL)
        c_set_error_debug(h, NULL, 0, "libpqc-dyber provider");
    va_start(ap, fmt);
    c_vset_error(h, (uint32_t)reason, fmt, ap);
    va_end(ap);
}

static const OSSL_ITEM pqc_reason_strings[] = {
    { PQC_R_INVALID_KEY,      "invalid key" },
    { PQC_R_MISSING_KEY,      "key material missing" },
    { PQC_R_BUFFER_TOO_SMALL, "output buffer too small" },
    { PQC_R_OPERATION_FAILED, "libpqc operation failed" },
    { PQC_R_NOT_SUPPORTED,    "not supported" },
    { PQC_R_BAD_ENCODING,     "bad key encoding" },
    { PQC_R_STATEFUL_KEY,     "operation refused for a stateful key" },
    { PQC_R_INVALID_ARGUMENT, "invalid argument" },
    { 0, NULL }
};

/* ========================================================================== */
/* Key objects                                                                 */
/* ========================================================================== */

PQC_PROV_KEY *pqc_prov_key_new(const PQC_PROV_ALG *alg)
{
    PQC_PROV_KEY *key;

    if (alg == NULL)
        return NULL;
    key = OPENSSL_zalloc(sizeof(*key));
    if (key == NULL)
        return NULL;
    key->alg = alg;
    key->refcnt = 1;
    key->lock = CRYPTO_THREAD_lock_new();
    if (key->lock == NULL)
        goto err;

    if (alg->kind == PQC_PROV_KEM) {
        key->kem = pqc_kem_new(alg->name);
        if (key->kem == NULL)
            goto err;
        key->pub_len  = pqc_kem_public_key_size(key->kem);
        key->priv_len = pqc_kem_secret_key_size(key->kem);
    } else {
        key->sig = pqc_sig_new(alg->name);
        if (key->sig == NULL)
            goto err;
        key->pub_len  = pqc_sig_public_key_size(key->sig);
        key->priv_len = pqc_sig_secret_key_size(key->sig);
        key->stateful = pqc_sig_is_stateful(key->sig);
    }
    return key;

err:
    pqc_prov_key_free(key);
    return NULL;
}

int pqc_prov_key_up_ref(PQC_PROV_KEY *key)
{
    int ref = 0;
    if (key == NULL)
        return 0;
    return CRYPTO_atomic_add(&key->refcnt, 1, &ref, key->lock);
}

void pqc_prov_key_free(PQC_PROV_KEY *key)
{
    int ref = 0;

    if (key == NULL)
        return;
    if (key->lock != NULL) {
        if (!CRYPTO_atomic_add(&key->refcnt, -1, &ref, key->lock) || ref > 0)
            return;
    }
    if (key->kem != NULL)
        pqc_kem_free(key->kem);
    if (key->sig != NULL)
        pqc_sig_free(key->sig);
    OPENSSL_free(key->pub);
    OPENSSL_clear_free(key->priv, key->priv_len);
    CRYPTO_THREAD_lock_free(key->lock);
    OPENSSL_free(key);
}

int pqc_prov_security_bits(const PQC_PROV_KEY *key)
{
    pqc_security_level_t lvl = (key->kem != NULL)
        ? pqc_kem_security_level(key->kem)
        : pqc_sig_security_level(key->sig);

    switch (lvl) {
    case PQC_SECURITY_LEVEL_1:
    case PQC_SECURITY_LEVEL_2: return 128;
    case PQC_SECURITY_LEVEL_3:
    case PQC_SECURITY_LEVEL_4: return 192;
    case PQC_SECURITY_LEVEL_5: return 256;
    default:                   return 0;
    }
}

/* Where the public key sits inside the private key, or -1 if it doesn't. */
static long embedded_pub_offset(const PQC_PROV_KEY *key)
{
    switch (key->alg->codec) {
    case PQC_CODEC_MLKEM:
        /* FIPS 203 dk = dk_PKE || ek || H(ek) || z */
        return (long)(key->priv_len - key->pub_len - 64);
    case PQC_CODEC_SLHDSA:
        /* FIPS 205 SK = SK.seed || SK.prf || PK.seed || PK.root */
        return (long)(key->priv_len - key->pub_len);
    default:
        break;
    }
    if (strncmp(key->alg->name, "SPHINCS+-", 9) == 0
            && key->priv_len == 2 * key->pub_len)
        return (long)key->pub_len;   /* same layout as SLH-DSA */
    return -1;
}

/* Pairwise consistency test for a key whose public key is not embedded. */
static int pairwise_check(const PQC_PROV_KEY *key,
                          const uint8_t *pub, const uint8_t *priv)
{
    int ok = 0;

    if (key->kem != NULL) {
        size_t ctl = pqc_kem_ciphertext_size(key->kem);
        size_t ssl = pqc_kem_shared_secret_size(key->kem);
        uint8_t *ct = OPENSSL_malloc(ctl);
        uint8_t *ss1 = OPENSSL_malloc(ssl), *ss2 = OPENSSL_malloc(ssl);

        if (ct != NULL && ss1 != NULL && ss2 != NULL
                && pqc_kem_encaps(key->kem, ct, ss1, pub) == PQC_OK
                && pqc_kem_decaps(key->kem, ss2, ct, priv) == PQC_OK
                && CRYPTO_memcmp(ss1, ss2, ssl) == 0)
            ok = 1;
        OPENSSL_free(ct);
        OPENSSL_clear_free(ss1, ssl);
        OPENSSL_clear_free(ss2, ssl);
    } else {
        static const uint8_t msg[] = "libpqc-dyber provider pairwise test";
        size_t sigl = pqc_sig_max_signature_size(key->sig);
        uint8_t *sig = OPENSSL_malloc(sigl);

        if (sig != NULL
                && pqc_sig_sign(key->sig, sig, &sigl, msg, sizeof(msg), priv) == PQC_OK
                && pqc_sig_verify(key->sig, msg, sizeof(msg), sig, sigl, pub) == PQC_OK)
            ok = 1;
        OPENSSL_free(sig);
    }
    return ok;
}

int pqc_prov_key_set(PQC_PROV_KEY *key,
                     const uint8_t *pub, size_t pub_len,
                     const uint8_t *priv, size_t priv_len)
{
    long off;
    uint8_t *newpub = NULL, *newpriv = NULL;

    if (pub == NULL && priv == NULL)
        return 0;
    if (pub != NULL && pub_len != key->pub_len) {
        PQC_RAISE(PQC_R_INVALID_KEY, "%s public key must be %zu bytes, got %zu",
                  key->alg->name, key->pub_len, pub_len);
        return 0;
    }
    if (priv != NULL && priv_len != key->priv_len) {
        PQC_RAISE(PQC_R_INVALID_KEY, "%s private key must be %zu bytes, got %zu",
                  key->alg->name, key->priv_len, priv_len);
        return 0;
    }

    off = embedded_pub_offset(key);
    if (priv != NULL && off >= 0) {
        if (pub != NULL
                && memcmp(pub, priv + off, key->pub_len) != 0) {
            PQC_RAISE(PQC_R_INVALID_KEY,
                      "%s public key does not match the private key",
                      key->alg->name);
            return 0;
        }
        pub = priv + off;
    } else if (priv != NULL && pub != NULL && !key->stateful) {
        if (!pairwise_check(key, pub, priv)) {
            PQC_RAISE(PQC_R_INVALID_KEY,
                      "%s public and private keys do not form a pair",
                      key->alg->name);
            return 0;
        }
    }

    if (pub != NULL) {
        newpub = OPENSSL_memdup(pub, key->pub_len);
        if (newpub == NULL)
            return 0;
    }
    if (priv != NULL) {
        newpriv = OPENSSL_malloc(key->priv_len);
        if (newpriv == NULL) {
            OPENSSL_free(newpub);
            return 0;
        }
        memcpy(newpriv, priv, key->priv_len);
    }

    if (newpub != NULL) {
        OPENSSL_free(key->pub);
        key->pub = newpub;
        key->has_pub = 1;
    }
    if (newpriv != NULL) {
        OPENSSL_clear_free(key->priv, key->priv_len);
        key->priv = newpriv;
        key->has_priv = 1;
    }
    return 1;
}

/* ========================================================================== */
/* Provider parameters                                                         */
/* ========================================================================== */

static const OSSL_PARAM pqc_param_types[] = {
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_NAME,      OSSL_PARAM_UTF8_PTR, NULL, 0),
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_VERSION,   OSSL_PARAM_UTF8_PTR, NULL, 0),
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_BUILDINFO, OSSL_PARAM_UTF8_PTR, NULL, 0),
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_STATUS,    OSSL_PARAM_INTEGER,  NULL, 0),
    OSSL_PARAM_END
};

static const OSSL_PARAM *pqc_prov_gettable_params(void *provctx)
{
    (void)provctx;
    return pqc_param_types;
}

static int pqc_prov_get_params(void *provctx, OSSL_PARAM params[])
{
    PQC_PROV_CTX *ctx = (PQC_PROV_CTX *)provctx;
    OSSL_PARAM *p;

    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_NAME);
    if (p != NULL && !OSSL_PARAM_set_utf8_ptr(p, "libpqc-dyber PQC provider"))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_VERSION);
    if (p != NULL && !OSSL_PARAM_set_utf8_ptr(p, pqc_version()))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_BUILDINFO);
    if (p != NULL && !OSSL_PARAM_set_utf8_ptr(p, ctx->buildinfo))
        return 0;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_STATUS);
    if (p != NULL && !OSSL_PARAM_set_int(p, 1))
        return 0;
    return 1;
}

static const OSSL_ALGORITHM *pqc_prov_query_operation(void *provctx,
                                                       int operation_id,
                                                       int *no_cache)
{
    PQC_PROV_CTX *ctx = (PQC_PROV_CTX *)provctx;

    *no_cache = 0;
    switch (operation_id) {
    case OSSL_OP_KEYMGMT:   return ctx->keymgmt;
    case OSSL_OP_KEM:       return ctx->kem;
    case OSSL_OP_SIGNATURE: return ctx->signature;
    case OSSL_OP_ENCODER:   return ctx->encoder;
    case OSSL_OP_DECODER:   return ctx->decoder;
    default:                return NULL;
    }
}

static const OSSL_ITEM *pqc_prov_get_reason_strings(void *provctx)
{
    (void)provctx;
    return pqc_reason_strings;
}

static void pqc_prov_teardown(void *provctx)
{
    PQC_PROV_CTX *ctx = (PQC_PROV_CTX *)provctx;

    if (ctx == NULL)
        return;
    /*
     * pqc_cleanup() is deliberately not called: it resets the library's
     * RNG hook, which an application linking the same libpqc may own.
     */
    OPENSSL_free(ctx->keymgmt);
    OPENSSL_free(ctx->kem);
    OPENSSL_free(ctx->signature);
    OPENSSL_free(ctx->encoder);
    OPENSSL_free(ctx->decoder);
    OPENSSL_free(ctx);
}

static const OSSL_DISPATCH pqc_provider_dispatch[] = {
    { OSSL_FUNC_PROVIDER_GETTABLE_PARAMS,    (void (*)(void))pqc_prov_gettable_params },
    { OSSL_FUNC_PROVIDER_GET_PARAMS,         (void (*)(void))pqc_prov_get_params },
    { OSSL_FUNC_PROVIDER_QUERY_OPERATION,    (void (*)(void))pqc_prov_query_operation },
    { OSSL_FUNC_PROVIDER_GET_REASON_STRINGS, (void (*)(void))pqc_prov_get_reason_strings },
    { OSSL_FUNC_PROVIDER_TEARDOWN,           (void (*)(void))pqc_prov_teardown },
    { 0, NULL }
};

/* ========================================================================== */
/* Algorithm tables                                                            */
/* ========================================================================== */

static int alg_available(const PQC_PROV_ALG *alg)
{
    if (alg->kind == PQC_PROV_KEM) {
        PQC_KEM *k = pqc_kem_new(alg->name);
        if (k == NULL)
            return 0;
        pqc_kem_free(k);
    } else {
        PQC_SIG *s = pqc_sig_new(alg->name);
        if (s == NULL)
            return 0;
        pqc_sig_free(s);
    }
    return 1;
}

typedef struct {
    const char *property;
    const OSSL_DISPATCH *fns;
} PQC_CODEC_ENTRY;

static const PQC_CODEC_ENTRY pqc_encoders[] = {
    { PQC_PROV_PROPERTY ",output=der,structure=PrivateKeyInfo",       pqc_encoder_der_pki_dispatch },
    { PQC_PROV_PROPERTY ",output=pem,structure=PrivateKeyInfo",       pqc_encoder_pem_pki_dispatch },
    { PQC_PROV_PROPERTY ",output=der,structure=SubjectPublicKeyInfo", pqc_encoder_der_spki_dispatch },
    { PQC_PROV_PROPERTY ",output=pem,structure=SubjectPublicKeyInfo", pqc_encoder_pem_spki_dispatch },
    { PQC_PROV_PROPERTY ",output=text",                               pqc_encoder_text_dispatch },
};
#define N_ENCODERS (sizeof(pqc_encoders) / sizeof(pqc_encoders[0]))

static const char *const pqc_decoder_props[] = {
    PQC_PROV_PROPERTY ",input=der,structure=PrivateKeyInfo",
    PQC_PROV_PROPERTY ",input=der,structure=SubjectPublicKeyInfo",
};
#define N_DECODERS (sizeof(pqc_decoder_props) / sizeof(pqc_decoder_props[0]))

static int build_tables(PQC_PROV_CTX *ctx)
{
    size_t nk = 0, nkem = 0, nsig = 0, nenc = 0, ndec = 0;

    ctx->keymgmt   = OPENSSL_zalloc((PQC_ALG_COUNT + 1) * sizeof(OSSL_ALGORITHM));
    ctx->kem       = OPENSSL_zalloc((PQC_ALG_COUNT + 1) * sizeof(OSSL_ALGORITHM));
    ctx->signature = OPENSSL_zalloc((PQC_ALG_COUNT + 1) * sizeof(OSSL_ALGORITHM));
    ctx->encoder   = OPENSSL_zalloc((PQC_ALG_COUNT * N_ENCODERS + 1) * sizeof(OSSL_ALGORITHM));
    ctx->decoder   = OPENSSL_zalloc((PQC_ALG_COUNT * N_DECODERS + 1) * sizeof(OSSL_ALGORITHM));
    if (ctx->keymgmt == NULL || ctx->kem == NULL || ctx->signature == NULL
            || ctx->encoder == NULL || ctx->decoder == NULL)
        return 0;

    for (size_t i = 0; i < PQC_ALG_COUNT; i++) {
        const PQC_PROV_ALG *alg = &pqc_prov_algs[i];
        OSSL_ALGORITHM a;

        if (!alg_available(alg))
            continue;

        a.algorithm_names = alg->ossl_names;
        a.property_definition = PQC_PROV_PROPERTY;
        a.algorithm_description = alg->description;

        a.implementation = pqc_keymgmt_dispatch[i];
        ctx->keymgmt[nk++] = a;

        if (alg->kind == PQC_PROV_KEM) {
            a.implementation = pqc_kem_dispatch;
            ctx->kem[nkem++] = a;
        } else {
            a.implementation = pqc_signature_dispatch;
            ctx->signature[nsig++] = a;
        }

        if (alg->codec == PQC_CODEC_NONE || s_oid_der_len[i] == 0)
            continue;
        for (size_t e = 0; e < N_ENCODERS; e++) {
            a.property_definition = pqc_encoders[e].property;
            a.implementation = pqc_encoders[e].fns;
            ctx->encoder[nenc++] = a;
        }
        for (size_t d = 0; d < N_DECODERS; d++) {
            a.property_definition = pqc_decoder_props[d];
            a.implementation = pqc_decoder_dispatch[i];
            ctx->decoder[ndec++] = a;
        }
    }
    return 1;
}

/* ========================================================================== */
/* OSSL_provider_init                                                          */
/* ========================================================================== */

#if defined(_WIN32)
__declspec(dllexport)
#elif defined(__GNUC__)
__attribute__((visibility("default")))
#endif
int OSSL_provider_init(const OSSL_CORE_HANDLE *handle,
                       const OSSL_DISPATCH *in,
                       const OSSL_DISPATCH **out,
                       void **provctx);

int OSSL_provider_init(const OSSL_CORE_HANDLE *handle,
                       const OSSL_DISPATCH *in,
                       const OSSL_DISPATCH **out,
                       void **provctx)
{
    OSSL_FUNC_core_obj_create_fn    *c_obj_create = NULL;
    OSSL_FUNC_core_obj_add_sigid_fn *c_obj_add_sigid = NULL;
    PQC_PROV_CTX *ctx;

    for (; in->function_id != 0; in++) {
        switch (in->function_id) {
        case OSSL_FUNC_CORE_NEW_ERROR:
            c_new_error = OSSL_FUNC_core_new_error(in);
            break;
        case OSSL_FUNC_CORE_SET_ERROR_DEBUG:
            c_set_error_debug = OSSL_FUNC_core_set_error_debug(in);
            break;
        case OSSL_FUNC_CORE_VSET_ERROR:
            c_vset_error = OSSL_FUNC_core_vset_error(in);
            break;
        case OSSL_FUNC_CORE_OBJ_CREATE:
            c_obj_create = OSSL_FUNC_core_obj_create(in);
            break;
        case OSSL_FUNC_CORE_OBJ_ADD_SIGID:
            c_obj_add_sigid = OSSL_FUNC_core_obj_add_sigid(in);
            break;
        case OSSL_FUNC_BIO_READ_EX:
            pqc_core_bio_read_ex = OSSL_FUNC_BIO_read_ex(in);
            break;
        case OSSL_FUNC_BIO_WRITE_EX:
            pqc_core_bio_write_ex = OSSL_FUNC_BIO_write_ex(in);
            break;
        default:
            break;
        }
    }
    s_handle = handle;

    if (pqc_init() != PQC_OK)
        return 0;

    /*
     * Register the OIDs (a no-op where OpenSSL already knows them, as 3.5+
     * does), and for the signature OIDs the "signature algorithm = key
     * algorithm, no digest" mapping X.509 verification looks up.
     */
    for (size_t i = 0; i < PQC_ALG_COUNT; i++) {
        const PQC_PROV_ALG *alg = &pqc_prov_algs[i];

        if (alg->oid == NULL)
            continue;
        s_oid_der_len[i] = oid_to_der(alg->oid, s_oid_der[i], sizeof(s_oid_der[i]));
        if (c_obj_create == NULL
                || !c_obj_create(handle, alg->oid, alg->oid_sn, alg->name)) {
            s_oid_der_len[i] = 0;   /* no encoders/decoders without the OID */
            continue;
        }
        if (alg->kind == PQC_PROV_SIG && c_obj_add_sigid != NULL)
            (void)c_obj_add_sigid(handle, alg->oid_sn, "", alg->oid_sn);
    }

    ctx = OPENSSL_zalloc(sizeof(*ctx));
    if (ctx == NULL)
        return 0;
    ctx->handle = handle;
    snprintf(ctx->buildinfo, sizeof(ctx->buildinfo), "libpqc-dyber %s", pqc_version());
    if (!build_tables(ctx)) {
        pqc_prov_teardown(ctx);
        return 0;
    }

    *out = pqc_provider_dispatch;
    *provctx = ctx;
    return 1;
}
