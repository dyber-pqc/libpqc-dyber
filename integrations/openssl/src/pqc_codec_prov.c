/*
 * libpqc-dyber OpenSSL 3.x Provider — Key Encoders and Decoders
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * SubjectPublicKeyInfo and PKCS#8 (OneAsymmetricKey) for the algorithms
 * with NIST-assigned OIDs, in DER and PEM, plus a text dump:
 *
 *   ML-KEM   draft-ietf-lamps-kyber-certificates
 *   ML-DSA   draft-ietf-lamps-dilithium-certificates
 *   SLH-DSA  RFC 9909
 *
 * Public key: the raw FIPS 203/204/205 encoding in the BIT STRING; the
 * AlgorithmIdentifier has no parameters.
 *
 * Private key, as written:
 *   ML-KEM   OCTET STRING { expandedKey OCTET STRING (dk) }        version 0
 *   ML-DSA   OCTET STRING { expandedKey OCTET STRING (sk) }        version 1,
 *            with the public key in [1] -- an ML-DSA public key cannot
 *            be recomputed from the expanded private key without the
 *            algorithm's internals, and OpenSSL 3.5 reads this form
 *   SLH-DSA  OCTET STRING { SK.seed || SK.prf || PK.seed || PK.root } version 0
 *
 * Private key, as read: the above, and for ML-KEM / ML-DSA also the "both"
 * form SEQUENCE { seed, expandedKey } that OpenSSL 3.5 writes by default
 * (the expanded key is used; the seed is not re-derived and so not
 * checked). The seed-only form is refused: libpqc has no API to expand a
 * seed into a key pair.
 *
 * PEM decoding is left to OpenSSL's own PEM-to-DER decoder (base or
 * default provider); encrypted PKCS#8 is decrypted by OpenSSL before it
 * reaches the decoder here. Writing encrypted PKCS#8 is not supported.
 */

#include "pqc_provider.h"

#include <openssl/core_names.h>
#include <openssl/core_object.h>
#include <openssl/params.h>
#include <openssl/evp.h>

#include <stdio.h>

#define PQC_MAX_DER_INPUT (1u << 20)

/* ========================================================================== */
/* Output helpers                                                              */
/* ========================================================================== */

static int out_write(OSSL_CORE_BIO *out, const void *data, size_t len)
{
    size_t written = 0;

    if (pqc_core_bio_write_ex == NULL)
        return 0;
    while (len > 0) {
        if (!pqc_core_bio_write_ex(out, data, len, &written) || written == 0)
            return 0;
        data = (const unsigned char *)data + written;
        len -= written;
    }
    return 1;
}

static int out_puts(OSSL_CORE_BIO *out, const char *s)
{
    return out_write(out, s, strlen(s));
}

/* ========================================================================== */
/* DER writer                                                                  */
/* ========================================================================== */

static size_t der_len_size(size_t len)
{
    if (len < 0x80) return 1;
    if (len < 0x100) return 2;
    if (len < 0x10000) return 3;
    return 4;   /* lengths stay below 2^24 here */
}

/* Writes tag and length at p (if p is not NULL); returns header size. */
static size_t der_header(uint8_t *p, uint8_t tag, size_t len)
{
    size_t n = der_len_size(len);

    if (p != NULL) {
        p[0] = tag;
        if (n == 1) {
            p[1] = (uint8_t)len;
        } else {
            p[1] = (uint8_t)(0x80 | (n - 1));
            for (size_t i = 0; i < n - 1; i++)
                p[2 + i] = (uint8_t)(len >> (8 * (n - 2 - i)));
        }
    }
    return 1 + n;
}

typedef struct {
    uint8_t *buf;
    size_t   len;
    size_t   cap;
} DER_BUF;

static int der_put(DER_BUF *b, const void *data, size_t len)
{
    if (b->len + len > b->cap)
        return 0;
    memcpy(b->buf + b->len, data, len);
    b->len += len;
    return 1;
}

static int der_put_header(DER_BUF *b, uint8_t tag, size_t len)
{
    uint8_t h[5];
    size_t n = der_header(h, tag, len);
    return der_put(b, h, n);
}

/* SEQUENCE { OID } */
static size_t algid_size(size_t oid_len)
{
    return der_header(NULL, 0x30, oid_len) + oid_len;
}

static int put_algid(DER_BUF *b, const uint8_t *oid, size_t oid_len)
{
    return der_put_header(b, 0x30, oid_len) && der_put(b, oid, oid_len);
}

/* SubjectPublicKeyInfo */
static uint8_t *build_spki(const PQC_PROV_KEY *key, size_t *outlen)
{
    size_t oid_len, bits, body, total;
    const uint8_t *oid = pqc_prov_oid_der(key->alg, &oid_len);
    DER_BUF b;

    if (oid == NULL || !key->has_pub)
        return NULL;
    bits = 1 + key->pub_len;
    body = algid_size(oid_len) + der_header(NULL, 0x03, bits) + bits;
    total = der_header(NULL, 0x30, body) + body;
    b.buf = OPENSSL_malloc(total);
    b.len = 0;
    b.cap = total;
    if (b.buf == NULL)
        return NULL;
    if (!der_put_header(&b, 0x30, body)
            || !put_algid(&b, oid, oid_len)
            || !der_put_header(&b, 0x03, bits)
            || !der_put(&b, "\0", 1)
            || !der_put(&b, key->pub, key->pub_len)) {
        OPENSSL_free(b.buf);
        return NULL;
    }
    *outlen = b.len;
    return b.buf;
}

/* PKCS#8 / OneAsymmetricKey */
static uint8_t *build_pkcs8(const PQC_PROV_KEY *key, size_t *outlen)
{
    size_t oid_len, inner, priv_os, pub_bits = 0, body, total;
    const uint8_t *oid = pqc_prov_oid_der(key->alg, &oid_len);
    int wrap = key->alg->codec == PQC_CODEC_MLKEM || key->alg->codec == PQC_CODEC_MLDSA;
    int with_pub = key->alg->codec == PQC_CODEC_MLDSA && key->has_pub;
    DER_BUF b;

    if (oid == NULL || !key->has_priv)
        return NULL;
    inner = wrap ? der_header(NULL, 0x04, key->priv_len) + key->priv_len
                 : key->priv_len;
    priv_os = der_header(NULL, 0x04, inner) + inner;
    if (with_pub)
        pub_bits = der_header(NULL, 0x81, 1 + key->pub_len) + 1 + key->pub_len;
    body = 3 /* INTEGER version */ + algid_size(oid_len) + priv_os + pub_bits;
    total = der_header(NULL, 0x30, body) + body;

    b.buf = OPENSSL_malloc(total);
    b.len = 0;
    b.cap = total;
    if (b.buf == NULL)
        return NULL;
    if (!der_put_header(&b, 0x30, body)
            || !der_put(&b, with_pub ? "\x02\x01\x01" : "\x02\x01\x00", 3)
            || !put_algid(&b, oid, oid_len)
            || !der_put_header(&b, 0x04, inner)
            || (wrap && !der_put_header(&b, 0x04, key->priv_len))
            || !der_put(&b, key->priv, key->priv_len)
            || (with_pub && (!der_put_header(&b, 0x81, 1 + key->pub_len)
                             || !der_put(&b, "\0", 1)
                             || !der_put(&b, key->pub, key->pub_len)))) {
        OPENSSL_clear_free(b.buf, total);
        return NULL;
    }
    *outlen = b.len;
    return b.buf;
}

/* ========================================================================== */
/* Encoders                                                                    */
/* ========================================================================== */

enum { ENC_DER = 0, ENC_PEM = 1 };

static void *pqc_enc_newctx(void *provctx)
{
    return provctx;   /* nothing to keep: the key carries everything */
}

static void pqc_enc_freectx(void *ctx)
{
    (void)ctx;
}

/* OpenSSL's rule: the first of private / public / parameters present in the
 * selection decides, and the structure must carry that part. */
static int check_selection(int selection, int supported)
{
    static const int checks[] = {
        OSSL_KEYMGMT_SELECT_PRIVATE_KEY,
        OSSL_KEYMGMT_SELECT_PUBLIC_KEY,
        OSSL_KEYMGMT_SELECT_ALL_PARAMETERS
    };

    if (selection == 0)
        return 1;
    for (size_t i = 0; i < sizeof(checks) / sizeof(checks[0]); i++) {
        if ((selection & checks[i]) != 0)
            return (supported & checks[i]) != 0;
    }
    return 0;
}

static int pqc_enc_pki_does_selection(void *provctx, int selection)
{
    (void)provctx;
    return check_selection(selection, OSSL_KEYMGMT_SELECT_PRIVATE_KEY);
}

static int pqc_enc_spki_does_selection(void *provctx, int selection)
{
    (void)provctx;
    return check_selection(selection, OSSL_KEYMGMT_SELECT_PUBLIC_KEY);
}

static int pqc_enc_text_does_selection(void *provctx, int selection)
{
    (void)provctx;
    return check_selection(selection, OSSL_KEYMGMT_SELECT_KEYPAIR
                                      | OSSL_KEYMGMT_SELECT_ALL_PARAMETERS);
}

static int write_pem(OSSL_CORE_BIO *out, const char *label,
                     const uint8_t *der, size_t der_len)
{
    char line[80];
    int ok;

    snprintf(line, sizeof(line), "-----BEGIN %s-----\n", label);
    ok = out_puts(out, line);
    for (size_t off = 0; ok && off < der_len; off += 48) {
        size_t n = der_len - off < 48 ? der_len - off : 48;
        int w = EVP_EncodeBlock((unsigned char *)line, der + off, (int)n);

        line[w] = '\n';
        ok = out_write(out, line, (size_t)w + 1);
    }
    if (ok) {
        snprintf(line, sizeof(line), "-----END %s-----\n", label);
        ok = out_puts(out, line);
    }
    OPENSSL_cleanse(line, sizeof(line));
    return ok;
}

static int encode_key(OSSL_CORE_BIO *out, const void *obj_raw, int format,
                      int private_part)
{
    const PQC_PROV_KEY *key = (const PQC_PROV_KEY *)obj_raw;
    uint8_t *der;
    size_t der_len = 0;
    int ok;

    if (key == NULL) {
        PQC_RAISE(PQC_R_NOT_SUPPORTED, "encoding needs a libpqc-dyber key object");
        return 0;
    }
    if (private_part ? !key->has_priv : !key->has_pub) {
        PQC_RAISE(PQC_R_MISSING_KEY, "%s key has no %s part to encode",
                  key->alg->name, private_part ? "private" : "public");
        return 0;
    }
    der = private_part ? build_pkcs8(key, &der_len) : build_spki(key, &der_len);
    if (der == NULL)
        return 0;
    if (format == ENC_DER)
        ok = out_write(out, der, der_len);
    else
        ok = write_pem(out, private_part ? "PRIVATE KEY" : "PUBLIC KEY",
                       der, der_len);
    OPENSSL_clear_free(der, der_len);
    return ok;
}

#define PQC_ENC_FN(fname, format, priv)                                          \
    static int fname(void *ctx, OSSL_CORE_BIO *out, const void *obj_raw,         \
                     const OSSL_PARAM obj_abstract[], int selection,             \
                     OSSL_PASSPHRASE_CALLBACK *cb, void *cbarg)                  \
    {                                                                            \
        (void)ctx; (void)obj_abstract; (void)selection; (void)cb; (void)cbarg;   \
        return encode_key(out, obj_raw, format, priv);                           \
    }

PQC_ENC_FN(pqc_enc_der_pki,  ENC_DER, 1)
PQC_ENC_FN(pqc_enc_pem_pki,  ENC_PEM, 1)
PQC_ENC_FN(pqc_enc_der_spki, ENC_DER, 0)
PQC_ENC_FN(pqc_enc_pem_spki, ENC_PEM, 0)

static int write_hex_block(OSSL_CORE_BIO *out, const char *label,
                           const uint8_t *data, size_t len)
{
    char buf[64];
    int ok = out_puts(out, label);

    for (size_t i = 0; ok && i < len; i++) {
        snprintf(buf, sizeof(buf), "%s%02x%s",
                 (i % 15 == 0) ? "    " : "", data[i],
                 (i + 1 == len) ? "\n" : (i % 15 == 14) ? ":\n" : ":");
        ok = out_puts(out, buf);
    }
    return ok;
}

static int pqc_enc_text(void *ctx, OSSL_CORE_BIO *out, const void *obj_raw,
                        const OSSL_PARAM obj_abstract[], int selection,
                        OSSL_PASSPHRASE_CALLBACK *cb, void *cbarg)
{
    const PQC_PROV_KEY *key = (const PQC_PROV_KEY *)obj_raw;
    char head[128];
    int priv = (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0;
    int ok = 1;
    (void)ctx; (void)obj_abstract; (void)cb; (void)cbarg;

    if (key == NULL)
        return 0;
    if (priv && !key->has_priv) {
        PQC_RAISE(PQC_R_MISSING_KEY, "%s key has no private part", key->alg->name);
        return 0;
    }
    snprintf(head, sizeof(head), "%s %s-Key:\n", key->alg->name,
             priv ? "Private" : "Public");
    ok = out_puts(out, head);
    if (ok && priv)
        ok = write_hex_block(out, "priv:\n", key->priv, key->priv_len);
    if (ok && key->has_pub && (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0)
        ok = write_hex_block(out, "pub:\n", key->pub, key->pub_len);
    return ok;
}

#define PQC_ENC_DISPATCH(tname, encfn, selfn)                                    \
    const OSSL_DISPATCH tname[] = {                                              \
        { OSSL_FUNC_ENCODER_NEWCTX,         (void (*)(void))pqc_enc_newctx },    \
        { OSSL_FUNC_ENCODER_FREECTX,        (void (*)(void))pqc_enc_freectx },   \
        { OSSL_FUNC_ENCODER_DOES_SELECTION, (void (*)(void))selfn },             \
        { OSSL_FUNC_ENCODER_ENCODE,         (void (*)(void))encfn },             \
        { 0, NULL }                                                              \
    };

PQC_ENC_DISPATCH(pqc_encoder_der_pki_dispatch,  pqc_enc_der_pki,  pqc_enc_pki_does_selection)
PQC_ENC_DISPATCH(pqc_encoder_pem_pki_dispatch,  pqc_enc_pem_pki,  pqc_enc_pki_does_selection)
PQC_ENC_DISPATCH(pqc_encoder_der_spki_dispatch, pqc_enc_der_spki, pqc_enc_spki_does_selection)
PQC_ENC_DISPATCH(pqc_encoder_pem_spki_dispatch, pqc_enc_pem_spki, pqc_enc_spki_does_selection)
PQC_ENC_DISPATCH(pqc_encoder_text_dispatch,     pqc_enc_text,     pqc_enc_text_does_selection)

/* ========================================================================== */
/* DER reader                                                                  */
/* ========================================================================== */

/* Reads one strict-DER TLV with the given tag from [*p, end). */
static int der_get(const uint8_t **p, const uint8_t *end, uint8_t tag,
                   const uint8_t **val, size_t *len)
{
    const uint8_t *q = *p;
    size_t l;

    if (end - q < 2 || q[0] != tag)
        return 0;
    l = q[1];
    q += 2;
    if (l & 0x80) {
        size_t n = l & 0x7f;
        if (n == 0 || n > 3 || (size_t)(end - q) < n || q[0] == 0)
            return 0;   /* indefinite, oversized or non-minimal */
        l = 0;
        for (size_t i = 0; i < n; i++)
            l = (l << 8) | q[i];
        q += n;
        if (l < 0x80)
            return 0;   /* non-minimal */
    }
    if ((size_t)(end - q) < l)
        return 0;
    *val = q;
    *len = l;
    *p = q + l;
    return 1;
}

static int der_peek(const uint8_t *p, const uint8_t *end, uint8_t tag)
{
    return p < end && *p == tag;
}

/* AlgorithmIdentifier with no parameters: is it this algorithm's OID? */
static int match_algid(const PQC_PROV_ALG *alg, const uint8_t **p,
                       const uint8_t *end, int *matched)
{
    const uint8_t *seq, *seq_end, *v;
    size_t seq_len, l, oid_len;
    const uint8_t *oid = pqc_prov_oid_der(alg, &oid_len);

    *matched = 0;
    if (!der_get(p, end, 0x30, &seq, &seq_len))
        return 0;
    seq_end = seq + seq_len;
    if (!der_get(&seq, seq_end, 0x06, &v, &l))
        return 0;
    if (oid != NULL && l + 2 == oid_len && memcmp(v, oid + 2, l) == 0)
        *matched = 1;
    if (*matched && seq != seq_end) {
        PQC_RAISE(PQC_R_BAD_ENCODING,
                  "%s AlgorithmIdentifier must not have parameters", alg->name);
        return 0;
    }
    return 1;
}

/* Returns 1 and sets *key when the DER is a key of this algorithm, 1 with
 * *key NULL when it is something else, 0 on a malformed key of ours. */
static int parse_spki(const PQC_PROV_ALG *alg, const uint8_t *der, size_t len,
                      PQC_PROV_KEY **key)
{
    const uint8_t *p = der, *end = der + len, *body, *bits;
    size_t body_len, bits_len;
    int matched;

    *key = NULL;
    if (!der_get(&p, end, 0x30, &body, &body_len) || p != end)
        return 1;
    end = body + body_len;
    if (!match_algid(alg, &body, end, &matched))
        return matched ? 0 : 1;
    if (!matched)
        return 1;
    if (!der_get(&body, end, 0x03, &bits, &bits_len) || body != end
            || bits_len < 1 || bits[0] != 0) {
        PQC_RAISE(PQC_R_BAD_ENCODING, "malformed %s SubjectPublicKeyInfo", alg->name);
        return 0;
    }
    *key = pqc_prov_key_new(alg);
    if (*key == NULL)
        return 0;
    if (!pqc_prov_key_set(*key, bits + 1, bits_len - 1, NULL, 0)) {
        pqc_prov_key_free(*key);
        *key = NULL;
        return 0;
    }
    return 1;
}

static int parse_pkcs8(const PQC_PROV_ALG *alg, const uint8_t *der, size_t len,
                       PQC_PROV_KEY **key)
{
    const uint8_t *p = der, *end = der + len, *body, *v, *priv, *pub = NULL;
    size_t body_len, l, priv_len, pub_len = 0;
    int matched, version;

    *key = NULL;
    if (!der_get(&p, end, 0x30, &body, &body_len) || p != end)
        return 1;
    end = body + body_len;
    if (!der_get(&body, end, 0x02, &v, &l) || l != 1 || v[0] > 1)
        return 1;
    version = v[0];
    if (!match_algid(alg, &body, end, &matched))
        return matched ? 0 : 1;
    if (!matched)
        return 1;
    if (!der_get(&body, end, 0x04, &priv, &priv_len))
        goto bad;
    if (der_peek(body, end, 0xA0) && !der_get(&body, end, 0xA0, &v, &l))
        goto bad;   /* attributes: skipped */
    if (der_peek(body, end, 0x81)) {
        if (version != 1 || !der_get(&body, end, 0x81, &v, &l) || l < 1 || v[0] != 0)
            goto bad;
        pub = v + 1;
        pub_len = l - 1;
    }
    if (body != end)
        goto bad;

    if (alg->codec == PQC_CODEC_MLKEM || alg->codec == PQC_CODEC_MLDSA) {
        const uint8_t *q = priv, *qend = priv + priv_len, *s, *e;
        size_t sl, el;

        if (der_peek(q, qend, 0x80)) {
            PQC_RAISE(PQC_R_NOT_SUPPORTED,
                      "%s seed-only private keys are not supported; "
                      "write the key with the expanded private key", alg->name);
            return 0;
        }
        if (der_peek(q, qend, 0x30)) {   /* both: SEQUENCE { seed, expandedKey } */
            const uint8_t *sq;
            size_t sql;
            if (!der_get(&q, qend, 0x30, &sq, &sql) || q != qend)
                goto bad;
            q = sq;
            qend = sq + sql;
            if (!der_get(&q, qend, 0x04, &s, &sl))
                goto bad;
            (void)s;
        }
        if (!der_get(&q, qend, 0x04, &e, &el) || q != qend)
            goto bad;
        priv = e;
        priv_len = el;
    }

    *key = pqc_prov_key_new(alg);
    if (*key == NULL)
        return 0;
    if (!pqc_prov_key_set(*key, pub, pub_len, priv, priv_len)) {
        pqc_prov_key_free(*key);
        *key = NULL;
        return 0;
    }
    return 1;

bad:
    PQC_RAISE(PQC_R_BAD_ENCODING, "malformed %s PKCS#8 private key", alg->name);
    return 0;
}

/* ========================================================================== */
/* Decoders                                                                    */
/* ========================================================================== */

typedef struct {
    const PQC_PROV_ALG *alg;
} PQC_DEC_CTX;

static void pqc_dec_freectx(void *vctx)
{
    OPENSSL_free(vctx);
}

static int read_all(OSSL_CORE_BIO *in, uint8_t **out, size_t *outlen)
{
    size_t cap = 4096, len = 0, n = 0;
    uint8_t *buf = OPENSSL_malloc(cap);

    if (buf == NULL || pqc_core_bio_read_ex == NULL)
        goto err;
    for (;;) {
        if (len == cap) {
            uint8_t *nb;
            if (cap >= PQC_MAX_DER_INPUT)
                goto err;
            nb = OPENSSL_clear_realloc(buf, cap, cap * 2);
            if (nb == NULL)
                goto err;
            buf = nb;
            cap *= 2;
        }
        if (!pqc_core_bio_read_ex(in, buf + len, cap - len, &n) || n == 0)
            break;
        len += n;
    }
    *out = buf;
    *outlen = len;
    return 1;

err:
    OPENSSL_clear_free(buf, cap);
    return 0;
}

static int pqc_dec_decode(void *vctx, OSSL_CORE_BIO *in, int selection,
                          OSSL_CALLBACK *data_cb, void *data_cbarg,
                          OSSL_PASSPHRASE_CALLBACK *pw_cb, void *pw_cbarg)
{
    PQC_DEC_CTX *ctx = (PQC_DEC_CTX *)vctx;
    PQC_PROV_KEY *key = NULL;
    uint8_t *der = NULL;
    size_t der_len = 0;
    int ok = 1;
    (void)pw_cb;
    (void)pw_cbarg;

    if (!read_all(in, &der, &der_len))
        return 1;   /* nothing we can read: not ours, let others try */

    if (selection == 0 || (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0)
        ok = parse_pkcs8(ctx->alg, der, der_len, &key);
    if (ok && key == NULL
            && (selection == 0 || (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0))
        ok = parse_spki(ctx->alg, der, der_len, &key);
    OPENSSL_clear_free(der, der_len);

    if (ok && key != NULL) {
        OSSL_PARAM params[4];
        int object_type = OSSL_OBJECT_PKEY;

        params[0] = OSSL_PARAM_construct_int(OSSL_OBJECT_PARAM_TYPE, &object_type);
        params[1] = OSSL_PARAM_construct_utf8_string(OSSL_OBJECT_PARAM_DATA_TYPE,
                                                     (char *)ctx->alg->name, 0);
        params[2] = OSSL_PARAM_construct_octet_string(OSSL_OBJECT_PARAM_REFERENCE,
                                                      &key, sizeof(key));
        params[3] = OSSL_PARAM_construct_end();
        ok = data_cb(params, data_cbarg);
    }
    /* pqc_km_load() takes the key and clears the reference; otherwise free. */
    pqc_prov_key_free(key);
    return ok;
}

static int pqc_dec_export_object(void *vctx, const void *reference,
                                 size_t reference_sz, OSSL_CALLBACK *export_cb,
                                 void *export_cbarg)
{
    const PQC_PROV_KEY *key;
    OSSL_PARAM params[3];
    int n = 0;
    (void)vctx;

    if (reference == NULL || reference_sz != sizeof(key))
        return 0;
    key = *(PQC_PROV_KEY *const *)reference;
    if (key == NULL)
        return 0;
    if (key->has_priv)
        params[n++] = OSSL_PARAM_construct_octet_string(
            OSSL_PKEY_PARAM_PRIV_KEY, key->priv, key->priv_len);
    if (key->has_pub)
        params[n++] = OSSL_PARAM_construct_octet_string(
            OSSL_PKEY_PARAM_PUB_KEY, key->pub, key->pub_len);
    params[n] = OSSL_PARAM_construct_end();
    return export_cb(params, export_cbarg);
}

static int pqc_dec_does_selection(void *provctx, int selection)
{
    (void)provctx;
    return selection == 0 || (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0;
}

#define PQC_DEC_X(id, kind, name, names, codec, oid, sn)                          \
    static void *pqc_dec_newctx_##id(void *provctx)                              \
    {                                                                            \
        PQC_DEC_CTX *c = OPENSSL_zalloc(sizeof(*c));                             \
        (void)provctx;                                                           \
        if (c != NULL)                                                           \
            c->alg = &pqc_prov_algs[PQC_ALG_##id];                               \
        return c;                                                                \
    }                                                                            \
    static const OSSL_DISPATCH pqc_dec_fns_##id[] = {                            \
        { OSSL_FUNC_DECODER_NEWCTX,         (void (*)(void))pqc_dec_newctx_##id }, \
        { OSSL_FUNC_DECODER_FREECTX,        (void (*)(void))pqc_dec_freectx },   \
        { OSSL_FUNC_DECODER_DOES_SELECTION, (void (*)(void))pqc_dec_does_selection }, \
        { OSSL_FUNC_DECODER_DECODE,         (void (*)(void))pqc_dec_decode },    \
        { OSSL_FUNC_DECODER_EXPORT_OBJECT,  (void (*)(void))pqc_dec_export_object }, \
        { 0, NULL }                                                              \
    };

PQC_PROV_ALG_LIST(PQC_DEC_X)

#define PQC_DEC_X_PTR(id, kind, name, names, codec, oid, sn) pqc_dec_fns_##id,

const OSSL_DISPATCH *const pqc_decoder_dispatch[PQC_ALG_COUNT] = {
    PQC_PROV_ALG_LIST(PQC_DEC_X_PTR)
};
