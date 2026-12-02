/*
 * libpqc-dyber OpenSSL 3.x Provider — Tests
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Everything here goes through OpenSSL's EVP API; the test does not link
 * libpqc. The provider is loaded into its own library context together
 * with OpenSSL's "base" provider (PEM-to-DER only), so no other
 * implementation of ML-KEM / ML-DSA / SLH-DSA can stand in for ours.
 *
 *  1. Every algorithm the provider advertises: key generation, then
 *     encapsulate/decapsulate or sign/verify (one-shot EVP_PKEY_sign and
 *     EVP_DigestSign), negative checks (tampered ciphertext, message,
 *     signature), key export/import through EVP_PKEY_todata/fromdata, and
 *     for algorithms with an OID a PKCS#8 / SubjectPublicKeyInfo round
 *     trip in DER and PEM. Stateful keys (LMS, XMSS) must refuse to be
 *     duplicated or exported, and must not repeat a signature.
 *
 *  2. NIST ACVP vectors (--kat FILE, tests/kat/{mlkem,mldsa,slhdsa}_acvp.txt
 *     files, which record their ACVP-Server commit and file hashes):
 *     ML-KEM decapsulation, ML-DSA and SLH-DSA signature verification
 *     (with their context strings), keys imported through EVP_PKEY_fromdata.
 *
 *  3. When OpenSSL itself implements ML-KEM / ML-DSA / SLH-DSA (3.5+),
 *     a cross-check in both directions against OpenSSL's implementation,
 *     exchanging keys as SubjectPublicKeyInfo and PKCS#8 DER.
 *
 * usage: test_openssl_provider [--all] [--kat FILE]...
 *   --all  also run LMS H20/H25 and XMSS 16/20 (key generation takes
 *          minutes to hours)
 * The provider is found through OPENSSL_MODULES.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/err.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/encoder.h>
#include <openssl/decoder.h>
#include <openssl/crypto.h>

#ifdef _WIN32
# define strtok_r strtok_s
#endif

#ifndef OSSL_SIGNATURE_PARAM_CONTEXT_STRING
# define OSSL_SIGNATURE_PARAM_CONTEXT_STRING "context-string"
#endif

#define PROPQ "provider=libpqc-dyber"

static int g_run = 0, g_failed = 0, g_skipped = 0;
static int g_all = 0;
static OSSL_LIB_CTX *g_ours = NULL;      /* pqc_provider + base */
static OSSL_LIB_CTX *g_openssl = NULL;   /* default only        */

#define CHECK(cond, ...)                                                    \
    do {                                                                    \
        g_run++;                                                            \
        if (!(cond)) {                                                      \
            g_failed++;                                                     \
            fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);            \
            fprintf(stderr, __VA_ARGS__);                                   \
            fprintf(stderr, "\n");                                          \
            ERR_print_errors_fp(stderr);                                    \
        }                                                                   \
        ERR_clear_error();                                                  \
    } while (0)

/* ========================================================================== */
/* Helpers                                                                     */
/* ========================================================================== */

static EVP_PKEY *keygen(OSSL_LIB_CTX *libctx, const char *alg, const char *propq)
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(libctx, alg, propq);

    if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0
            || EVP_PKEY_generate(ctx, &pkey) <= 0)
        pkey = NULL;
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static int encaps(OSSL_LIB_CTX *libctx, EVP_PKEY *pub, const char *propq,
                  unsigned char **ct, size_t *ctlen,
                  unsigned char **ss, size_t *sslen)
{
    int ok = 0;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(libctx, pub, propq);

    *ct = *ss = NULL;
    if (ctx == NULL || EVP_PKEY_encapsulate_init(ctx, NULL) <= 0
            || EVP_PKEY_encapsulate(ctx, NULL, ctlen, NULL, sslen) <= 0)
        goto end;
    *ct = OPENSSL_malloc(*ctlen);
    *ss = OPENSSL_malloc(*sslen);
    if (*ct == NULL || *ss == NULL
            || EVP_PKEY_encapsulate(ctx, *ct, ctlen, *ss, sslen) <= 0)
        goto end;
    ok = 1;
end:
    EVP_PKEY_CTX_free(ctx);
    if (!ok) {
        OPENSSL_free(*ct);
        OPENSSL_free(*ss);
        *ct = *ss = NULL;
    }
    return ok;
}

static int decaps(OSSL_LIB_CTX *libctx, EVP_PKEY *priv, const char *propq,
                  const unsigned char *ct, size_t ctlen,
                  unsigned char **ss, size_t *sslen)
{
    int ok = 0;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(libctx, priv, propq);

    *ss = NULL;
    if (ctx == NULL || EVP_PKEY_decapsulate_init(ctx, NULL) <= 0
            || EVP_PKEY_decapsulate(ctx, NULL, sslen, ct, ctlen) <= 0)
        goto end;
    *ss = OPENSSL_malloc(*sslen);
    if (*ss == NULL || EVP_PKEY_decapsulate(ctx, *ss, sslen, ct, ctlen) <= 0)
        goto end;
    ok = 1;
end:
    EVP_PKEY_CTX_free(ctx);
    if (!ok) {
        OPENSSL_free(*ss);
        *ss = NULL;
    }
    return ok;
}

static OSSL_PARAM *ctx_params(OSSL_PARAM p[2], const unsigned char *ctxstr,
                              size_t ctxlen)
{
    if (ctxstr == NULL)
        return NULL;
    p[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                             (void *)ctxstr, ctxlen);
    p[1] = OSSL_PARAM_construct_end();
    return p;
}

/* EVP_DigestSign with no digest: the message is signed as is. */
static int sign_msg(OSSL_LIB_CTX *libctx, EVP_PKEY *key, const char *propq,
                    const unsigned char *msg, size_t msglen,
                    const unsigned char *ctxstr, size_t ctxlen,
                    unsigned char **sig, size_t *siglen)
{
    OSSL_PARAM p[2];
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    int ok = 0;

    *sig = NULL;
    if (md == NULL
            || EVP_DigestSignInit_ex(md, NULL, NULL, libctx, propq, key,
                                     ctx_params(p, ctxstr, ctxlen)) <= 0
            || EVP_DigestSign(md, NULL, siglen, msg, msglen) <= 0)
        goto end;
    *sig = OPENSSL_malloc(*siglen);
    if (*sig == NULL || EVP_DigestSign(md, *sig, siglen, msg, msglen) <= 0)
        goto end;
    ok = 1;
end:
    EVP_MD_CTX_free(md);
    if (!ok) {
        OPENSSL_free(*sig);
        *sig = NULL;
    }
    return ok;
}

static int verify_msg(OSSL_LIB_CTX *libctx, EVP_PKEY *key, const char *propq,
                      const unsigned char *msg, size_t msglen,
                      const unsigned char *ctxstr, size_t ctxlen,
                      const unsigned char *sig, size_t siglen)
{
    OSSL_PARAM p[2];
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    int ok = 0;

    if (md != NULL
            && EVP_DigestVerifyInit_ex(md, NULL, NULL, libctx, propq, key,
                                       ctx_params(p, ctxstr, ctxlen)) > 0)
        ok = EVP_DigestVerify(md, sig, siglen, msg, msglen) == 1;
    EVP_MD_CTX_free(md);
    ERR_clear_error();
    return ok;
}

static unsigned char *encode_key(EVP_PKEY *pkey, int selection,
                                 const char *format, const char *structure,
                                 size_t *len)
{
    unsigned char *data = NULL;
    OSSL_ENCODER_CTX *ectx =
        OSSL_ENCODER_CTX_new_for_pkey(pkey, selection, format, structure, NULL);

    if (ectx == NULL || OSSL_ENCODER_CTX_get_num_encoders(ectx) == 0
            || !OSSL_ENCODER_to_data(ectx, &data, len))
        data = NULL;
    OSSL_ENCODER_CTX_free(ectx);
    return data;
}

static EVP_PKEY *decode_key(OSSL_LIB_CTX *libctx, const char *propq,
                            const char *format, const char *keytype,
                            int selection, const unsigned char *data, size_t len)
{
    EVP_PKEY *pkey = NULL;
    OSSL_DECODER_CTX *dctx = OSSL_DECODER_CTX_new_for_pkey(
        &pkey, format, NULL, keytype, selection, libctx, propq);

    if (dctx == NULL || !OSSL_DECODER_from_data(dctx, &data, &len))
        pkey = NULL;
    OSSL_DECODER_CTX_free(dctx);
    return pkey;
}

static int provider_of(EVP_PKEY *pkey, const char *name)
{
    const OSSL_PROVIDER *p = EVP_PKEY_get0_provider(pkey);
    return p != NULL && strcmp(OSSL_PROVIDER_get0_name(p), name) == 0;
}

/* ========================================================================== */
/* 1. Every advertised algorithm                                               */
/* ========================================================================== */

#define MAX_ALGS 128
static char *g_kems[MAX_ALGS], *g_sigs[MAX_ALGS];
static int g_nkems = 0, g_nsigs = 0;

static void collect_kem(EVP_KEM *kem, void *arg)
{
    (void)arg;
    if (g_nkems < MAX_ALGS
            && strcmp(OSSL_PROVIDER_get0_name(EVP_KEM_get0_provider(kem)),
                      "pqc_provider") == 0)
        g_kems[g_nkems++] = OPENSSL_strdup(EVP_KEM_get0_name(kem));
}

static void collect_sig(EVP_SIGNATURE *sig, void *arg)
{
    (void)arg;
    if (g_nsigs < MAX_ALGS
            && strcmp(OSSL_PROVIDER_get0_name(EVP_SIGNATURE_get0_provider(sig)),
                      "pqc_provider") == 0)
        g_sigs[g_nsigs++] = OPENSSL_strdup(EVP_SIGNATURE_get0_name(sig));
}

/* ML-KEM, ML-DSA, SLH-DSA (not the hybrids built on them) */
static int has_oid(const char *alg)
{
    if (strchr(alg, '+') != NULL)
        return 0;
    return strncmp(alg, "ML-KEM-", 7) == 0 || strncmp(alg, "ML-DSA-", 7) == 0
        || strncmp(alg, "SLH-DSA-", 8) == 0;
}

static int is_stateful(const char *alg)
{
    return strncmp(alg, "LMS-", 4) == 0 || strncmp(alg, "XMSS-", 5) == 0;
}

static int is_slow_stateful(const char *alg)
{
    return strcmp(alg, "LMS-SHA256-H20") == 0 || strcmp(alg, "LMS-SHA256-H25") == 0
        || strcmp(alg, "XMSS-SHA2-16-256") == 0 || strcmp(alg, "XMSS-SHA2-20-256") == 0;
}

/* todata -> fromdata, then the copy must match the original. */
static EVP_PKEY *roundtrip_params(EVP_PKEY *pkey, const char *alg, int selection)
{
    OSSL_PARAM *params = NULL;
    EVP_PKEY *copy = NULL;
    EVP_PKEY_CTX *ctx = NULL;

    if (EVP_PKEY_todata(pkey, selection, &params) <= 0)
        goto end;
    ctx = EVP_PKEY_CTX_new_from_name(g_ours, alg, PROPQ);
    if (ctx == NULL || EVP_PKEY_fromdata_init(ctx) <= 0
            || EVP_PKEY_fromdata(ctx, &copy, selection, params) <= 0)
        copy = NULL;
end:
    OSSL_PARAM_free(params);
    EVP_PKEY_CTX_free(ctx);
    return copy;
}

static int codec_roundtrip(EVP_PKEY *pkey, const char *alg,
                           EVP_PKEY **priv_out, EVP_PKEY **pub_out)
{
    static const char *const formats[] = { "DER", "PEM" };
    int ok = 1;

    *priv_out = *pub_out = NULL;
    for (int f = 0; f < 2; f++) {
        size_t plen = 0, slen = 0;
        unsigned char *pki = encode_key(pkey, EVP_PKEY_KEYPAIR, formats[f],
                                        "PrivateKeyInfo", &plen);
        unsigned char *spki = encode_key(pkey, EVP_PKEY_PUBLIC_KEY, formats[f],
                                         "SubjectPublicKeyInfo", &slen);
        EVP_PKEY *priv = NULL, *pub = NULL;
        /*
         * DER: only our decoders may take part. PEM needs the base
         * provider's PEM-to-DER decoder, so the property cannot be strict.
         */
        const char *pq = f == 0 ? PROPQ : NULL;

        CHECK(pki != NULL, "%s: %s PrivateKeyInfo encoder", alg, formats[f]);
        CHECK(spki != NULL, "%s: %s SubjectPublicKeyInfo encoder", alg, formats[f]);
        if (pki != NULL)
            priv = decode_key(g_ours, pq, formats[f], NULL, EVP_PKEY_KEYPAIR,
                              pki, plen);
        if (spki != NULL)
            pub = decode_key(g_ours, pq, formats[f], NULL, EVP_PKEY_PUBLIC_KEY,
                             spki, slen);
        CHECK(priv != NULL && EVP_PKEY_is_a(priv, alg)
                  && provider_of(priv, "pqc_provider"),
              "%s: %s PrivateKeyInfo decodes to our key", alg, formats[f]);
        CHECK(pub != NULL && EVP_PKEY_is_a(pub, alg),
              "%s: %s SubjectPublicKeyInfo decodes", alg, formats[f]);
        if (priv != NULL)
            CHECK(EVP_PKEY_eq(priv, pkey) == 1, "%s: decoded private key equals", alg);
        if (pub != NULL)
            CHECK(EVP_PKEY_eq(pub, pkey) == 1, "%s: decoded public key equals", alg);
        if (pki == NULL || spki == NULL || priv == NULL || pub == NULL)
            ok = 0;
        OPENSSL_free(pki);
        OPENSSL_free(spki);
        if (f == 1 && ok) {
            *priv_out = priv;
            *pub_out = pub;
        } else {
            EVP_PKEY_free(priv);
            EVP_PKEY_free(pub);
        }
    }
    return ok;
}

static void test_kem(const char *alg)
{
    EVP_PKEY *key = keygen(g_ours, alg, PROPQ), *pubonly = NULL, *copy = NULL;
    EVP_PKEY *dpriv = NULL, *dpub = NULL;
    unsigned char *ct = NULL, *ss = NULL, *ss2 = NULL, *ss3 = NULL;
    size_t ctlen = 0, sslen = 0, ss2len = 0, ss3len = 0;

    CHECK(key != NULL, "%s: key generation", alg);
    if (key == NULL)
        return;
    CHECK(provider_of(key, "pqc_provider"), "%s: key comes from pqc_provider", alg);
    CHECK(EVP_PKEY_get_security_bits(key) >= 128, "%s: security bits", alg);

    CHECK(encaps(g_ours, key, PROPQ, &ct, &ctlen, &ss, &sslen), "%s: encapsulate", alg);
    if (ct != NULL) {
        CHECK(decaps(g_ours, key, PROPQ, ct, ctlen, &ss2, &ss2len), "%s: decapsulate", alg);
        CHECK(ss2 != NULL && ss2len == sslen && memcmp(ss, ss2, sslen) == 0,
              "%s: shared secrets agree", alg);
        /* A modified ciphertext must not give the same secret (it may fail). */
        ct[ctlen / 2] ^= 0x01;
        if (decaps(g_ours, key, PROPQ, ct, ctlen, &ss3, &ss3len))
            CHECK(ss3len != sslen || memcmp(ss, ss3, sslen) != 0,
                  "%s: tampered ciphertext gives another secret", alg);
        OPENSSL_free(ss3);
        ss3 = NULL;
        ct[ctlen / 2] ^= 0x01;
        CHECK(!decaps(g_ours, key, PROPQ, ct, ctlen - 1, &ss3, &ss3len),
              "%s: short ciphertext refused", alg);
        OPENSSL_free(ss3);
        ss3 = NULL;
    }

    /* Public-only copy encapsulates; private-only key decapsulates. */
    pubonly = roundtrip_params(key, alg, EVP_PKEY_PUBLIC_KEY);
    CHECK(pubonly != NULL, "%s: public key todata/fromdata", alg);
    copy = roundtrip_params(key, alg, EVP_PKEY_KEYPAIR);
    CHECK(copy != NULL && EVP_PKEY_eq(copy, key) == 1,
          "%s: key pair todata/fromdata", alg);
    if (pubonly != NULL && ct != NULL) {
        unsigned char *c2 = NULL, *s2 = NULL, *s3 = NULL;
        size_t c2l = 0, s2l = 0, s3l = 0;
        CHECK(encaps(g_ours, pubonly, PROPQ, &c2, &c2l, &s2, &s2l)
                  && decaps(g_ours, copy != NULL ? copy : key, PROPQ, c2, c2l, &s3, &s3l)
                  && s2l == s3l && memcmp(s2, s3, s2l) == 0,
              "%s: imported keys interoperate", alg);
        OPENSSL_free(s3);
        s3 = NULL;
        CHECK(!decaps(g_ours, pubonly, PROPQ, ct, ctlen, &s3, &s3l),
              "%s: public-only key refuses to decapsulate", alg);
        OPENSSL_free(c2);
        OPENSSL_free(s2);
        OPENSSL_free(s3);
    }

    if (has_oid(alg) && codec_roundtrip(key, alg, &dpriv, &dpub)) {
        unsigned char *c2 = NULL, *s2 = NULL, *s3 = NULL;
        size_t c2l = 0, s2l = 0, s3l = 0;
        CHECK(encaps(g_ours, dpub, PROPQ, &c2, &c2l, &s2, &s2l)
                  && decaps(g_ours, dpriv, PROPQ, c2, c2l, &s3, &s3l)
                  && s2l == s3l && memcmp(s2, s3, s2l) == 0,
              "%s: decoded keys interoperate", alg);
        OPENSSL_free(c2);
        OPENSSL_free(s2);
        OPENSSL_free(s3);
    }

    OPENSSL_free(ct);
    OPENSSL_free(ss);
    OPENSSL_free(ss2);
    OPENSSL_free(ss3);
    EVP_PKEY_free(dpriv);
    EVP_PKEY_free(dpub);
    EVP_PKEY_free(copy);
    EVP_PKEY_free(pubonly);
    EVP_PKEY_free(key);
}

static int sign_raw(EVP_PKEY *key, const unsigned char *msg, size_t msglen,
                    unsigned char **sig, size_t *siglen)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(g_ours, key, PROPQ);
    int ok = 0;

    *sig = NULL;
    if (ctx != NULL && EVP_PKEY_sign_init(ctx) > 0
            && EVP_PKEY_sign(ctx, NULL, siglen, msg, msglen) > 0
            && (*sig = OPENSSL_malloc(*siglen)) != NULL
            && EVP_PKEY_sign(ctx, *sig, siglen, msg, msglen) > 0)
        ok = 1;
    EVP_PKEY_CTX_free(ctx);
    if (!ok) {
        OPENSSL_free(*sig);
        *sig = NULL;
    }
    return ok;
}

static int verify_raw(EVP_PKEY *key, const unsigned char *msg, size_t msglen,
                      const unsigned char *sig, size_t siglen)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(g_ours, key, PROPQ);
    int ok = ctx != NULL && EVP_PKEY_verify_init(ctx) > 0
             && EVP_PKEY_verify(ctx, sig, siglen, msg, msglen) == 1;
    EVP_PKEY_CTX_free(ctx);
    ERR_clear_error();
    return ok;
}

static void test_sig(const char *alg)
{
    static const unsigned char msg[] = "libpqc-dyber OpenSSL provider test message";
    static const unsigned char ctxstr[] = "provider-test-context";
    EVP_PKEY *key, *pubonly = NULL, *dpriv = NULL, *dpub = NULL;
    unsigned char *sig = NULL, *sig2 = NULL;
    size_t siglen = 0, sig2len = 0;
    int stateful = is_stateful(alg);
    int ctx_ok = has_oid(alg);   /* ML-DSA and SLH-DSA take a context */

    if (!g_all && is_slow_stateful(alg)) {
        printf("  skip %s (key generation is slow; use --all)\n", alg);
        g_skipped++;
        return;
    }

    key = keygen(g_ours, alg, PROPQ);
    CHECK(key != NULL, "%s: key generation", alg);
    if (key == NULL)
        return;
    CHECK(provider_of(key, "pqc_provider"), "%s: key comes from pqc_provider", alg);

    CHECK(sign_msg(g_ours, key, PROPQ, msg, sizeof(msg), NULL, 0, &sig, &siglen),
          "%s: EVP_DigestSign", alg);
    if (sig != NULL) {
        CHECK(verify_msg(g_ours, key, PROPQ, msg, sizeof(msg), NULL, 0, sig, siglen),
              "%s: EVP_DigestVerify", alg);
        CHECK(verify_raw(key, msg, sizeof(msg), sig, siglen),
              "%s: EVP_PKEY_verify accepts the EVP_DigestSign signature", alg);
        CHECK(!verify_msg(g_ours, key, PROPQ, msg, sizeof(msg) - 1, NULL, 0, sig, siglen),
              "%s: other message rejected", alg);
        sig[siglen / 2] ^= 0x01;
        CHECK(!verify_msg(g_ours, key, PROPQ, msg, sizeof(msg), NULL, 0, sig, siglen),
              "%s: tampered signature rejected", alg);
        sig[siglen / 2] ^= 0x01;
    }
    CHECK(sign_raw(key, msg, sizeof(msg), &sig2, &sig2len)
              && verify_msg(g_ours, key, PROPQ, msg, sizeof(msg), NULL, 0, sig2, sig2len),
          "%s: EVP_PKEY_sign", alg);
    if (stateful && sig != NULL && sig2 != NULL)
        CHECK(siglen != sig2len || memcmp(sig, sig2, siglen) != 0,
              "%s: two signatures use different one-time keys", alg);
    OPENSSL_free(sig2);
    sig2 = NULL;

    if (ctx_ok) {
        CHECK(sign_msg(g_ours, key, PROPQ, msg, sizeof(msg), ctxstr, sizeof(ctxstr),
                       &sig2, &sig2len)
                  && verify_msg(g_ours, key, PROPQ, msg, sizeof(msg), ctxstr,
                                sizeof(ctxstr), sig2, sig2len),
              "%s: sign/verify with a context string", alg);
        if (sig2 != NULL)
            CHECK(!verify_msg(g_ours, key, PROPQ, msg, sizeof(msg), NULL, 0, sig2, sig2len),
                  "%s: context string is bound into the signature", alg);
    } else {
        CHECK(!sign_msg(g_ours, key, PROPQ, msg, sizeof(msg), ctxstr, sizeof(ctxstr),
                        &sig2, &sig2len),
              "%s: non-empty context string refused", alg);
    }
    OPENSSL_free(sig2);
    sig2 = NULL;

    pubonly = roundtrip_params(key, alg, EVP_PKEY_PUBLIC_KEY);
    CHECK(pubonly != NULL, "%s: public key todata/fromdata", alg);
    if (pubonly != NULL && sig != NULL) {
        CHECK(verify_msg(g_ours, pubonly, PROPQ, msg, sizeof(msg), NULL, 0, sig, siglen),
              "%s: imported public key verifies", alg);
        CHECK(!sign_msg(g_ours, pubonly, PROPQ, msg, sizeof(msg), NULL, 0, &sig2, &sig2len),
              "%s: public-only key refuses to sign", alg);
        OPENSSL_free(sig2);
        sig2 = NULL;
    }

    if (stateful) {
        EVP_PKEY *dup = EVP_PKEY_dup(key);
        OSSL_PARAM *params = NULL;
        CHECK(dup == NULL, "%s: stateful private key cannot be duplicated", alg);
        CHECK(EVP_PKEY_todata(key, EVP_PKEY_KEYPAIR, &params) <= 0,
              "%s: stateful private key cannot be exported", alg);
        EVP_PKEY_free(dup);
        OSSL_PARAM_free(params);
    } else {
        EVP_PKEY *copy = roundtrip_params(key, alg, EVP_PKEY_KEYPAIR);
        CHECK(copy != NULL && EVP_PKEY_eq(copy, key) == 1,
              "%s: key pair todata/fromdata", alg);
        EVP_PKEY_free(copy);
    }

    if (has_oid(alg) && codec_roundtrip(key, alg, &dpriv, &dpub)) {
        CHECK(sign_msg(g_ours, dpriv, PROPQ, msg, sizeof(msg), NULL, 0, &sig2, &sig2len)
                  && verify_msg(g_ours, dpub, PROPQ, msg, sizeof(msg), NULL, 0, sig2, sig2len),
              "%s: decoded keys sign and verify", alg);
        OPENSSL_free(sig2);
    }

    OPENSSL_free(sig);
    EVP_PKEY_free(dpriv);
    EVP_PKEY_free(dpub);
    EVP_PKEY_free(pubonly);
    EVP_PKEY_free(key);
}

/* ========================================================================== */
/* 2. NIST ACVP vectors through the provider                                   */
/* ========================================================================== */

static unsigned char *unhex(const char *s, size_t *len)
{
    size_t n = strlen(s);
    unsigned char *out;

    if (strcmp(s, "-") == 0) {
        *len = 0;
        return OPENSSL_zalloc(1);
    }
    if (n % 2 != 0)
        return NULL;
    out = OPENSSL_malloc(n / 2 + 1);
    if (out == NULL)
        return NULL;
    for (size_t i = 0; i < n / 2; i++) {
        unsigned int v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1) {
            OPENSSL_free(out);
            return NULL;
        }
        out[i] = (unsigned char)v;
    }
    *len = n / 2;
    return out;
}

static EVP_PKEY *from_raw(const char *alg, const char *param,
                          const unsigned char *data, size_t len)
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(g_ours, alg, PROPQ);
    OSSL_PARAM p[2];
    int sel = strcmp(param, OSSL_PKEY_PARAM_PRIV_KEY) == 0 ? EVP_PKEY_KEYPAIR
                                                           : EVP_PKEY_PUBLIC_KEY;

    p[0] = OSSL_PARAM_construct_octet_string(param, (void *)data, len);
    p[1] = OSSL_PARAM_construct_end();
    if (ctx == NULL || EVP_PKEY_fromdata_init(ctx) <= 0
            || EVP_PKEY_fromdata(ctx, &pkey, sel, p) <= 0)
        pkey = NULL;
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

/* Splits a line into at most max space-separated fields, in place. */
static int split(char *line, char **f, int max)
{
    int n = 0;
    char *save = NULL;

    for (char *t = strtok_r(line, " \t\r\n", &save); t != NULL && n < max;
         t = strtok_r(NULL, " \t\r\n", &save))
        f[n++] = t;
    return n;
}

static void run_kat_file(const char *path)
{
    FILE *fp = fopen(path, "r");
    size_t cap = 1 << 16;
    char *line = malloc(cap);
    int n_decap = 0, n_sigver = 0, n_bad = 0;

    CHECK(fp != NULL && line != NULL, "open %s", path);
    if (fp == NULL || line == NULL) {
        free(line);
        if (fp != NULL)
            fclose(fp);
        return;
    }
    printf("  %s\n", path);
    for (;;) {
        size_t len = 0;
        int c;
        char *f[8];
        int nf;

        /* read a whole line, however long (SLH-DSA signatures are ~100 KB hex) */
        while ((c = fgetc(fp)) != EOF && c != '\n') {
            if (len + 1 >= cap) {
                char *nl = realloc(line, cap * 2);
                if (nl == NULL)
                    break;
                line = nl;
                cap *= 2;
            }
            line[len++] = (char)c;
        }
        if (c == EOF && len == 0)
            break;
        line[len] = '\0';
        if (line[0] == '#' || line[0] == '\0')
            continue;
        nf = split(line, f, 8);

        if (nf == 6 && strcmp(f[0], "decap") == 0) {
            /* decap SET TCID dk c k */
            char alg[32];
            size_t dkl, cl, kl, ssl = 0;
            unsigned char *dk = unhex(f[3], &dkl), *ct = unhex(f[4], &cl);
            unsigned char *k = unhex(f[5], &kl), *ss = NULL;
            EVP_PKEY *key;

            snprintf(alg, sizeof(alg), "ML-KEM-%s", f[1]);
            key = from_raw(alg, OSSL_PKEY_PARAM_PRIV_KEY, dk, dkl);
            if (key == NULL || !decaps(g_ours, key, PROPQ, ct, cl, &ss, &ssl)
                    || ssl != kl || memcmp(ss, k, kl) != 0) {
                n_bad++;
                fprintf(stderr, "    ACVP %s decap tcId %s failed\n", alg, f[2]);
            }
            n_decap++;
            OPENSSL_free(dk);
            OPENSSL_free(ct);
            OPENSSL_free(k);
            OPENSSL_free(ss);
            EVP_PKEY_free(key);
        } else if (nf == 8 && strcmp(f[0], "sigver") == 0) {
            /* sigver ALG TCID pk msg ctx sig PASS */
            size_t pkl, ml, cl, sl;
            unsigned char *pk = unhex(f[3], &pkl), *m = unhex(f[4], &ml);
            unsigned char *cx = unhex(f[5], &cl), *s = unhex(f[6], &sl);
            int want = atoi(f[7]), got;
            EVP_PKEY *key = from_raw(f[1], OSSL_PKEY_PARAM_PUB_KEY, pk, pkl);

            got = key != NULL && verify_msg(g_ours, key, PROPQ, m, ml, cx, cl, s, sl);
            if (key == NULL || got != want) {
                n_bad++;
                fprintf(stderr, "    ACVP %s sigver tcId %s: expected %d, got %d%s\n",
                        f[1], f[2], want, got, key == NULL ? " (key import failed)" : "");
            }
            n_sigver++;
            OPENSSL_free(pk);
            OPENSSL_free(m);
            OPENSSL_free(cx);
            OPENSSL_free(s);
            EVP_PKEY_free(key);
        }
    }
    fclose(fp);
    free(line);
    printf("    %d decapsulation and %d signature-verification vectors, %d failed\n",
           n_decap, n_sigver, n_bad);
    CHECK(n_decap + n_sigver > 0, "%s: no usable vectors", path);
    CHECK(n_bad == 0, "%s: %d ACVP vectors failed", path, n_bad);
}

/* ========================================================================== */
/* 3. Cross-check against OpenSSL's own implementation                         */
/* ========================================================================== */

/* Moves a key into the other library context through DER. */
static EVP_PKEY *transfer(EVP_PKEY *src, int priv, OSSL_LIB_CTX *dst, const char *propq)
{
    size_t len = 0;
    unsigned char *der = encode_key(src, priv ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY,
                                    "DER", priv ? "PrivateKeyInfo" : "SubjectPublicKeyInfo",
                                    &len);
    EVP_PKEY *out = NULL;

    if (der != NULL)
        out = decode_key(dst, propq, "DER", NULL,
                         priv ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, der, len);
    OPENSSL_clear_free(der, len);
    return out;
}

static void cross_kem(const char *alg)
{
    EVP_PKEY *ours = keygen(g_ours, alg, PROPQ), *theirs = keygen(g_openssl, alg, NULL);
    EVP_PKEY *t_pub = NULL, *o_pub = NULL, *t_priv = NULL, *o_priv = NULL;
    unsigned char *ct = NULL, *ss = NULL, *ss2 = NULL;
    size_t ctlen, sslen, ss2len;

    CHECK(ours != NULL && theirs != NULL, "%s: keys from both implementations", alg);
    if (ours == NULL || theirs == NULL)
        goto end;

    /* OpenSSL encapsulates to our public key, we decapsulate. */
    t_pub = transfer(ours, 0, g_openssl, NULL);
    CHECK(t_pub != NULL, "%s: OpenSSL reads our SubjectPublicKeyInfo", alg);
    if (t_pub != NULL && encaps(g_openssl, t_pub, NULL, &ct, &ctlen, &ss, &sslen)) {
        CHECK(decaps(g_ours, ours, PROPQ, ct, ctlen, &ss2, &ss2len)
                  && ss2len == sslen && memcmp(ss, ss2, sslen) == 0,
              "%s: OpenSSL encapsulates, libpqc decapsulates", alg);
    } else {
        CHECK(0, "%s: OpenSSL encapsulation to our key", alg);
    }
    OPENSSL_free(ct); OPENSSL_free(ss); OPENSSL_free(ss2);
    ct = ss = ss2 = NULL;

    /* We encapsulate to OpenSSL's public key, OpenSSL decapsulates. */
    o_pub = transfer(theirs, 0, g_ours, PROPQ);
    CHECK(o_pub != NULL && provider_of(o_pub, "pqc_provider"),
          "%s: we read OpenSSL's SubjectPublicKeyInfo", alg);
    if (o_pub != NULL && encaps(g_ours, o_pub, PROPQ, &ct, &ctlen, &ss, &sslen)) {
        CHECK(decaps(g_openssl, theirs, NULL, ct, ctlen, &ss2, &ss2len)
                  && ss2len == sslen && memcmp(ss, ss2, sslen) == 0,
              "%s: libpqc encapsulates, OpenSSL decapsulates", alg);
    } else {
        CHECK(0, "%s: our encapsulation to OpenSSL's key", alg);
    }
    OPENSSL_free(ct); OPENSSL_free(ss); OPENSSL_free(ss2);
    ct = ss = ss2 = NULL;

    /* Private keys: ours in OpenSSL, OpenSSL's (seed + expanded form) in ours. */
    t_priv = transfer(ours, 1, g_openssl, NULL);
    o_priv = transfer(theirs, 1, g_ours, PROPQ);
    CHECK(t_priv != NULL, "%s: OpenSSL reads our PKCS#8", alg);
    CHECK(o_priv != NULL && provider_of(o_priv, "pqc_provider"),
          "%s: we read OpenSSL's PKCS#8", alg);
    if (t_priv != NULL && encaps(g_ours, ours, PROPQ, &ct, &ctlen, &ss, &sslen)) {
        CHECK(decaps(g_openssl, t_priv, NULL, ct, ctlen, &ss2, &ss2len)
                  && ss2len == sslen && memcmp(ss, ss2, sslen) == 0,
              "%s: OpenSSL decapsulates with our exported private key", alg);
    }
    OPENSSL_free(ct); OPENSSL_free(ss); OPENSSL_free(ss2);
    ct = ss = ss2 = NULL;
    if (o_priv != NULL && encaps(g_openssl, theirs, NULL, &ct, &ctlen, &ss, &sslen)) {
        CHECK(decaps(g_ours, o_priv, PROPQ, ct, ctlen, &ss2, &ss2len)
                  && ss2len == sslen && memcmp(ss, ss2, sslen) == 0,
              "%s: we decapsulate with OpenSSL's exported private key", alg);
    }
    OPENSSL_free(ct); OPENSSL_free(ss); OPENSSL_free(ss2);
end:
    EVP_PKEY_free(ours); EVP_PKEY_free(theirs);
    EVP_PKEY_free(t_pub); EVP_PKEY_free(o_pub);
    EVP_PKEY_free(t_priv); EVP_PKEY_free(o_priv);
}

static void cross_sig(const char *alg)
{
    static const unsigned char msg[] = "cross-implementation message";
    static const unsigned char cx[] = "ctx";
    EVP_PKEY *ours = keygen(g_ours, alg, PROPQ), *theirs = keygen(g_openssl, alg, NULL);
    EVP_PKEY *t_pub = NULL, *o_pub = NULL, *t_priv = NULL, *o_priv = NULL;
    unsigned char *sig = NULL;
    size_t siglen;

    CHECK(ours != NULL && theirs != NULL, "%s: keys from both implementations", alg);
    if (ours == NULL || theirs == NULL)
        goto end;
    t_pub = transfer(ours, 0, g_openssl, NULL);
    o_pub = transfer(theirs, 0, g_ours, PROPQ);
    CHECK(t_pub != NULL, "%s: OpenSSL reads our SubjectPublicKeyInfo", alg);
    CHECK(o_pub != NULL && provider_of(o_pub, "pqc_provider"),
          "%s: we read OpenSSL's SubjectPublicKeyInfo", alg);

    for (int with_ctx = 0; with_ctx < 2; with_ctx++) {
        const unsigned char *c = with_ctx ? cx : NULL;
        size_t cl = with_ctx ? sizeof(cx) : 0;

        if (t_pub != NULL && sign_msg(g_ours, ours, PROPQ, msg, sizeof(msg), c, cl,
                                      &sig, &siglen)) {
            CHECK(verify_msg(g_openssl, t_pub, NULL, msg, sizeof(msg), c, cl, sig, siglen),
                  "%s: libpqc signs, OpenSSL verifies (context %d)", alg, with_ctx);
            OPENSSL_free(sig);
            sig = NULL;
        }
        if (o_pub != NULL && sign_msg(g_openssl, theirs, NULL, msg, sizeof(msg), c, cl,
                                      &sig, &siglen)) {
            CHECK(verify_msg(g_ours, o_pub, PROPQ, msg, sizeof(msg), c, cl, sig, siglen),
                  "%s: OpenSSL signs, libpqc verifies (context %d)", alg, with_ctx);
            CHECK(!verify_msg(g_ours, o_pub, PROPQ, msg, sizeof(msg) - 1, c, cl, sig, siglen),
                  "%s: libpqc rejects OpenSSL's signature on another message", alg);
            OPENSSL_free(sig);
            sig = NULL;
        }
    }

    t_priv = transfer(ours, 1, g_openssl, NULL);
    o_priv = transfer(theirs, 1, g_ours, PROPQ);
    CHECK(t_priv != NULL, "%s: OpenSSL reads our PKCS#8", alg);
    CHECK(o_priv != NULL && provider_of(o_priv, "pqc_provider"),
          "%s: we read OpenSSL's PKCS#8", alg);
    if (t_priv != NULL && sign_msg(g_openssl, t_priv, NULL, msg, sizeof(msg), NULL, 0,
                                   &sig, &siglen)) {
        CHECK(verify_msg(g_ours, ours, PROPQ, msg, sizeof(msg), NULL, 0, sig, siglen),
              "%s: OpenSSL signs with our exported private key", alg);
        OPENSSL_free(sig);
        sig = NULL;
    }
    if (o_priv != NULL && sign_msg(g_ours, o_priv, PROPQ, msg, sizeof(msg), NULL, 0,
                                   &sig, &siglen)) {
        CHECK(verify_msg(g_openssl, theirs, NULL, msg, sizeof(msg), NULL, 0, sig, siglen),
              "%s: we sign with OpenSSL's exported private key", alg);
        OPENSSL_free(sig);
        sig = NULL;
    }
end:
    EVP_PKEY_free(ours); EVP_PKEY_free(theirs);
    EVP_PKEY_free(t_pub); EVP_PKEY_free(o_pub);
    EVP_PKEY_free(t_priv); EVP_PKEY_free(o_priv);
}

static int openssl_has(const char *alg)
{
    EVP_KEYMGMT *km = EVP_KEYMGMT_fetch(g_openssl, alg, NULL);
    int ok = km != NULL;
    EVP_KEYMGMT_free(km);
    ERR_clear_error();
    return ok;
}

/* ========================================================================== */

int main(int argc, char **argv)
{
    OSSL_PROVIDER *pqc, *base, *dflt;
    const char *kat[8];
    int nkat = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--all") == 0) {
            g_all = 1;
        } else if (strcmp(argv[i], "--kat") == 0 && i + 1 < argc && nkat < 8) {
            kat[nkat++] = argv[++i];
        } else {
            fprintf(stderr, "usage: %s [--all] [--kat FILE]...\n", argv[0]);
            return 2;
        }
    }

    printf("OpenSSL %s\n", OpenSSL_version(OPENSSL_VERSION));
    g_ours = OSSL_LIB_CTX_new();
    g_openssl = OSSL_LIB_CTX_new();
    pqc = OSSL_PROVIDER_load(g_ours, "pqc_provider");
    base = OSSL_PROVIDER_load(g_ours, "base");
    dflt = OSSL_PROVIDER_load(g_openssl, "default");
    if (pqc == NULL || base == NULL || dflt == NULL) {
        fprintf(stderr, "cannot load providers (is OPENSSL_MODULES set?)\n");
        ERR_print_errors_fp(stderr);
        return 1;
    }

    {
        const char *name = NULL, *version = NULL;
        OSSL_PARAM p[3];
        p[0] = OSSL_PARAM_construct_utf8_ptr(OSSL_PROV_PARAM_NAME, (char **)&name, 0);
        p[1] = OSSL_PARAM_construct_utf8_ptr(OSSL_PROV_PARAM_VERSION, (char **)&version, 0);
        p[2] = OSSL_PARAM_construct_end();
        CHECK(OSSL_PROVIDER_get_params(pqc, p) && name != NULL && version != NULL,
              "provider name and version");
        printf("provider: %s %s\n", name ? name : "?", version ? version : "?");
    }

    EVP_KEM_do_all_provided(g_ours, collect_kem, NULL);
    EVP_SIGNATURE_do_all_provided(g_ours, collect_sig, NULL);
    printf("\n[1] %d KEMs and %d signature algorithms advertised\n", g_nkems, g_nsigs);
    CHECK(g_nkems >= 3 && g_nsigs >= 15, "ML-KEM, ML-DSA and SLH-DSA at least");
    for (int i = 0; i < g_nkems; i++) {
        int before = g_failed;
        test_kem(g_kems[i]);
        printf("  %-26s %s\n", g_kems[i], g_failed == before ? "ok" : "FAILED");
        fflush(stdout);
    }
    for (int i = 0; i < g_nsigs; i++) {
        int before = g_failed;
        test_sig(g_sigs[i]);
        if (!(!g_all && is_slow_stateful(g_sigs[i])))
            printf("  %-26s %s\n", g_sigs[i], g_failed == before ? "ok" : "FAILED");
        fflush(stdout);
    }

    printf("\n[2] NIST ACVP vectors through the provider\n");
    if (nkat == 0)
        printf("  none given (--kat)\n");
    for (int i = 0; i < nkat; i++)
        run_kat_file(kat[i]);

    printf("\n[3] cross-check against OpenSSL's implementation\n");
    if (!openssl_has("ML-KEM-768") && !openssl_has("ML-DSA-65")) {
        printf("  OpenSSL %s has no ML-KEM / ML-DSA: skipped\n",
               OpenSSL_version(OPENSSL_VERSION_STRING));
        g_skipped++;
    } else {
        for (int i = 0; i < g_nkems; i++) {
            if (has_oid(g_kems[i]) && openssl_has(g_kems[i])) {
                int before = g_failed;
                cross_kem(g_kems[i]);
                printf("  %-26s %s\n", g_kems[i], g_failed == before ? "ok" : "FAILED");
            }
        }
        for (int i = 0; i < g_nsigs; i++) {
            if (has_oid(g_sigs[i]) && openssl_has(g_sigs[i])) {
                int before = g_failed;
                cross_sig(g_sigs[i]);
                printf("  %-26s %s\n", g_sigs[i], g_failed == before ? "ok" : "FAILED");
                fflush(stdout);
            }
        }
    }

    for (int i = 0; i < g_nkems; i++)
        OPENSSL_free(g_kems[i]);
    for (int i = 0; i < g_nsigs; i++)
        OPENSSL_free(g_sigs[i]);
    OSSL_PROVIDER_unload(pqc);
    OSSL_PROVIDER_unload(base);
    OSSL_PROVIDER_unload(dflt);
    OSSL_LIB_CTX_free(g_ours);
    OSSL_LIB_CTX_free(g_openssl);

    printf("\n%d checks, %d failed, %d skipped\n", g_run, g_failed, g_skipped);
    return g_failed == 0 ? 0 : 1;
}
