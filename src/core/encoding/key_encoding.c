/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * SubjectPublicKeyInfo and OneAsymmetricKey (PKCS#8) encodings for ML-KEM
 * (RFC 9935), ML-DSA (RFC 9881) and SLH-DSA (RFC 9909). See
 * include/pqc/encoding.h for the formats and the checks made.
 *
 *   SubjectPublicKeyInfo ::= SEQUENCE {
 *       algorithm         SEQUENCE { algorithm OBJECT IDENTIFIER },
 *       subjectPublicKey  BIT STRING }
 *
 *   OneAsymmetricKey ::= SEQUENCE {
 *       version              INTEGER { v1(0), v2(1) },
 *       privateKeyAlgorithm  SEQUENCE { algorithm OBJECT IDENTIFIER },
 *       privateKey           OCTET STRING,
 *       attributes       [0] IMPLICIT Attributes OPTIONAL,
 *       publicKey        [1] IMPLICIT BIT STRING OPTIONAL }  -- v2 only
 */

#include <string.h>

#include "pqc/encoding.h"
#include "pqc/kem.h"
#include "pqc/sig.h"
#include "pqc/pqc_config.h"
#include "core/encoding/der.h"
#include "core/common/ct_check.h"

#ifdef PQC_ENABLE_KEM_MLKEM
#include "core/kem/mlkem/mlkem.h"
#endif
#ifdef PQC_ENABLE_SIG_MLDSA
#include "core/sig/mldsa/mldsa.h"
#endif

/* ------------------------------------------------------------------ */
/* Algorithm table                                                      */
/* ------------------------------------------------------------------ */

enum { KIND_MLKEM = 1, KIND_MLDSA = 2, KIND_SLHDSA = 3 };

#define OID_LEN 9   /* 2.16.840.1.101.3.4.{3,4}.x, x < 128 */

typedef struct {
    const char *name;
    const char *dotted;
    uint8_t arc;      /* 4 = kems, 3 = sigAlgs (NIST CSOR) */
    uint8_t last;
    int kind;
} enc_alg_t;

static const enc_alg_t enc_algs[] = {
    { "ML-KEM-512",         "2.16.840.1.101.3.4.4.1",  4,  1, KIND_MLKEM  },
    { "ML-KEM-768",         "2.16.840.1.101.3.4.4.2",  4,  2, KIND_MLKEM  },
    { "ML-KEM-1024",        "2.16.840.1.101.3.4.4.3",  4,  3, KIND_MLKEM  },
    { "ML-DSA-44",          "2.16.840.1.101.3.4.3.17", 3, 17, KIND_MLDSA  },
    { "ML-DSA-65",          "2.16.840.1.101.3.4.3.18", 3, 18, KIND_MLDSA  },
    { "ML-DSA-87",          "2.16.840.1.101.3.4.3.19", 3, 19, KIND_MLDSA  },
    { "SLH-DSA-SHA2-128s",  "2.16.840.1.101.3.4.3.20", 3, 20, KIND_SLHDSA },
    { "SLH-DSA-SHA2-128f",  "2.16.840.1.101.3.4.3.21", 3, 21, KIND_SLHDSA },
    { "SLH-DSA-SHA2-192s",  "2.16.840.1.101.3.4.3.22", 3, 22, KIND_SLHDSA },
    { "SLH-DSA-SHA2-192f",  "2.16.840.1.101.3.4.3.23", 3, 23, KIND_SLHDSA },
    { "SLH-DSA-SHA2-256s",  "2.16.840.1.101.3.4.3.24", 3, 24, KIND_SLHDSA },
    { "SLH-DSA-SHA2-256f",  "2.16.840.1.101.3.4.3.25", 3, 25, KIND_SLHDSA },
    { "SLH-DSA-SHAKE-128s", "2.16.840.1.101.3.4.3.26", 3, 26, KIND_SLHDSA },
    { "SLH-DSA-SHAKE-128f", "2.16.840.1.101.3.4.3.27", 3, 27, KIND_SLHDSA },
    { "SLH-DSA-SHAKE-192s", "2.16.840.1.101.3.4.3.28", 3, 28, KIND_SLHDSA },
    { "SLH-DSA-SHAKE-192f", "2.16.840.1.101.3.4.3.29", 3, 29, KIND_SLHDSA },
    { "SLH-DSA-SHAKE-256s", "2.16.840.1.101.3.4.3.30", 3, 30, KIND_SLHDSA },
    { "SLH-DSA-SHAKE-256f", "2.16.840.1.101.3.4.3.31", 3, 31, KIND_SLHDSA },
};

#define N_ALGS (sizeof enc_algs / sizeof enc_algs[0])

static void oid_bytes(const enc_alg_t *a, uint8_t out[OID_LEN])
{
    /* 2.16 -> 96; 840 -> 86 48; 1; 101; 3; 4 */
    static const uint8_t prefix[7] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04 };
    memcpy(out, prefix, sizeof prefix);
    out[7] = a->arc;
    out[8] = a->last;
}

static const enc_alg_t *alg_by_name(const char *name)
{
    size_t i;
    if (!name) return NULL;
    for (i = 0; i < N_ALGS; i++)
        if (strcmp(enc_algs[i].name, name) == 0)
            return &enc_algs[i];
    return NULL;
}

static const enc_alg_t *alg_by_oid(const uint8_t *oid, size_t len)
{
    uint8_t b[OID_LEN];
    size_t i;
    if (len != OID_LEN) return NULL;
    for (i = 0; i < N_ALGS; i++) {
        oid_bytes(&enc_algs[i], b);
        if (memcmp(b, oid, OID_LEN) == 0)
            return &enc_algs[i];
    }
    return NULL;
}

const char *pqc_algorithm_oid(const char *algorithm)
{
    const enc_alg_t *a = alg_by_name(algorithm);
    return a ? a->dotted : NULL;
}

/* ------------------------------------------------------------------ */
/* Sizes and the operations behind the consistency checks               */
/* ------------------------------------------------------------------ */

typedef struct {
    const enc_alg_t *alg;
    PQC_KEM *kem;
    PQC_SIG *sig;
    size_t pk_len, sk_len;
    size_t seed_len;      /* length of the encoded seed; 0 if no seed form */
} enc_ctx_t;

static pqc_status_t ctx_open(enc_ctx_t *c, const enc_alg_t *a)
{
    memset(c, 0, sizeof *c);
    c->alg = a;
    if (a->kind == KIND_MLKEM) {
        c->kem = pqc_kem_new(a->name);
        if (!c->kem) return PQC_ERROR_NOT_SUPPORTED;
        c->pk_len = pqc_kem_public_key_size(c->kem);
        c->sk_len = pqc_kem_secret_key_size(c->kem);
        c->seed_len = pqc_kem_seed_size(c->kem);
    } else {
        c->sig = pqc_sig_new(a->name);
        if (!c->sig) return PQC_ERROR_NOT_SUPPORTED;
        c->pk_len = pqc_sig_public_key_size(c->sig);
        c->sk_len = pqc_sig_secret_key_size(c->sig);
        /* RFC 9909 has no seed-only form for SLH-DSA. */
        c->seed_len = a->kind == KIND_MLDSA ? pqc_sig_seed_size(c->sig) : 0;
    }
    if (c->pk_len == 0 || c->sk_len == 0 ||
        (a->kind != KIND_SLHDSA && c->seed_len == 0))
        return PQC_ERROR_INTERNAL;
    return PQC_OK;
}

static void ctx_close(enc_ctx_t *c)
{
    pqc_kem_free(c->kem);
    pqc_sig_free(c->sig);
    c->kem = NULL;
    c->sig = NULL;
}

static pqc_status_t keygen_seed(const enc_ctx_t *c, uint8_t *pk, uint8_t *sk,
                                const uint8_t *seed, size_t seed_len)
{
    if (c->kem)
        return pqc_kem_keygen_from_seed(c->kem, pk, sk, seed, seed_len);
    return pqc_sig_keygen_from_seed(c->sig, pk, sk, seed, seed_len);
}

/* FIPS 203 section 7.2 check on a public key; others pass. */
static pqc_status_t check_public(const enc_ctx_t *c, const uint8_t *pk)
{
#ifdef PQC_ENABLE_KEM_MLKEM
    if (c->alg->kind == KIND_MLKEM) {
        const pqc_mlkem_params_t *p =
            c->alg->last == 1 ? &PQC_MLKEM_512 :
            c->alg->last == 2 ? &PQC_MLKEM_768 : &PQC_MLKEM_1024;
        return pqc_mlkem_check_ek(p, pk) ? PQC_OK : PQC_ERROR_INVALID_KEY;
    }
#endif
    (void)c;
    (void)pk;
    return PQC_OK;
}

/* Constant-time equality whose verdict alone is declassified. */
static int same_ct(const uint8_t *a, const uint8_t *b, size_t len)
{
    int eq = pqc_memcmp_ct(a, b, len) == 0;
    PQC_CT_DECLASSIFY(&eq, sizeof eq);
    return eq;
}

/*
 * The public key of an expanded secret key, checking the key on the way
 * (see encoding.h).
 */
static pqc_status_t pk_from_expanded(const enc_ctx_t *c, uint8_t *pk,
                                     const uint8_t *sk)
{
    pqc_status_t rc = PQC_ERROR_NOT_SUPPORTED;

    switch (c->alg->kind) {
#ifdef PQC_ENABLE_KEM_MLKEM
    case KIND_MLKEM: {
        const pqc_mlkem_params_t *p =
            c->alg->last == 1 ? &PQC_MLKEM_512 :
            c->alg->last == 2 ? &PQC_MLKEM_768 : &PQC_MLKEM_1024;
        if (!pqc_mlkem_check_dk(p, sk) || !pqc_mlkem_pct(p, sk))
            return PQC_ERROR_INVALID_KEY;
        /* dk = dk_pke || ek || H(ek) || z */
        memcpy(pk, sk + p->indcpa_sk_bytes, p->pk_bytes);
        rc = PQC_OK;
        break;
    }
#endif
#ifdef PQC_ENABLE_SIG_MLDSA
    case KIND_MLDSA: {
        const pqc_mldsa_params_t *p =
            c->alg->last == 17 ? &PQC_MLDSA_44 :
            c->alg->last == 18 ? &PQC_MLDSA_65 : &PQC_MLDSA_87;
        rc = pqc_mldsa_pk_from_sk(p, pk, sk);
        break;
    }
#endif
    case KIND_SLHDSA: {
        /* SK.seed || SK.prf || PK.seed || PK.root: regenerate PK.root. */
        uint8_t *sk2 = (uint8_t *)pqc_malloc(c->sk_len);
        size_t n = c->sk_len / 4;
        if (!sk2) return PQC_ERROR_ALLOC;
        rc = pqc_sig_keygen_from_seed(c->sig, pk, sk2, sk, 3 * n);
        if (rc == PQC_OK && !same_ct(sk2, sk, c->sk_len))
            rc = PQC_ERROR_INVALID_KEY;
        pqc_free(sk2, c->sk_len);
        break;
    }
    default:
        break;
    }
    return rc;
}

/*
 * Complete and check a private key. At least one of seed and sk_in is
 * given; pk_in is optional. Writes the expanded key to sk_out and the
 * public key to pk_out (c->sk_len and c->pk_len bytes).
 */
static pqc_status_t resolve_private(const enc_ctx_t *c,
                                    const uint8_t *seed,
                                    const uint8_t *sk_in,
                                    const uint8_t *pk_in,
                                    uint8_t *sk_out, uint8_t *pk_out)
{
    pqc_status_t rc;

    if (seed) {
        rc = keygen_seed(c, pk_out, sk_out, seed, c->seed_len);
        if (rc != PQC_OK)
            return rc;
        /* RFC 9935 section 8 / RFC 9881 section 8.2 seed consistency. */
        if (sk_in && !same_ct(sk_in, sk_out, c->sk_len))
            return PQC_ERROR_INVALID_KEY;
    } else {
        memcpy(sk_out, sk_in, c->sk_len);
        rc = pk_from_expanded(c, pk_out, sk_out);
        if (rc != PQC_OK)
            return rc;
    }
    if (pk_in && memcmp(pk_in, pk_out, c->pk_len) != 0)
        return PQC_ERROR_INVALID_KEY;
    return check_public(c, pk_out);
}

/* Copy to a caller's output buffer under the conventions of encoding.h. */
static pqc_status_t put_output(uint8_t *buf, size_t *len,
                               const uint8_t *src, size_t n)
{
    if (!buf) {
        if (len) *len = n;
        return PQC_OK;
    }
    if (!len) return PQC_ERROR_INVALID_ARGUMENT;
    if (*len < n) {
        *len = n;
        return PQC_ERROR_BUFFER_TOO_SMALL;
    }
    if (n) memcpy(buf, src, n);
    *len = n;
    return PQC_OK;
}

/* Capacity check before writing an encoding of `need` bytes. */
static pqc_status_t check_room(uint8_t *der, size_t *der_len, size_t need)
{
    size_t cap = *der_len;

    *der_len = need;
    if (der && cap < need)
        return PQC_ERROR_BUFFER_TOO_SMALL;
    return PQC_OK;
}

/* AlgorithmIdentifier with absent parameters: 30 0b 06 09 <oid>. */
#define ALGID_LEN (2 + 2 + OID_LEN)

static size_t put_algid(uint8_t *out, const enc_alg_t *a)
{
    size_t o = 0;
    o += pqc_der_put_header(out + o, PQC_DER_SEQUENCE, 2 + OID_LEN);
    o += pqc_der_put_header(out + o, PQC_DER_OID, OID_LEN);
    oid_bytes(a, out + o);
    return o + OID_LEN;
}

/*
 * Reads an AlgorithmIdentifier whose parameters must be absent. A
 * well-formed one with an OID not in the table is PQC_ERROR_NOT_SUPPORTED.
 */
static pqc_status_t read_algid(pqc_der_reader *r, const enc_alg_t **alg)
{
    pqc_der_reader ai;
    const uint8_t *oid;
    size_t oid_len;

    if (pqc_der_enter(r, PQC_DER_SEQUENCE, &ai) != 0 ||
        pqc_der_read(&ai, PQC_DER_OID, &oid, &oid_len) != 0 ||
        oid_len == 0 || (oid[oid_len - 1] & 0x80))
        return PQC_ERROR_INVALID_ARGUMENT;
    *alg = alg_by_oid(oid, oid_len);
    if (!*alg)
        return PQC_ERROR_NOT_SUPPORTED;
    /* Parameters MUST be absent (RFC 9935 sec. 3, 9881 sec. 2, 9909 sec. 3) */
    if (!pqc_der_at_end(&ai))
        return PQC_ERROR_INVALID_ARGUMENT;
    return PQC_OK;
}

/* ------------------------------------------------------------------ */
/* SubjectPublicKeyInfo                                                 */
/* ------------------------------------------------------------------ */

pqc_status_t pqc_spki_encode(const char *algorithm,
                             const uint8_t *public_key, size_t public_key_len,
                             uint8_t *der, size_t *der_len)
{
    const enc_alg_t *a = alg_by_name(algorithm);
    enc_ctx_t c;
    size_t body, need, o = 0;
    pqc_status_t rc;

    if (!a || !public_key || !der_len) return PQC_ERROR_INVALID_ARGUMENT;
    rc = ctx_open(&c, a);
    if (rc == PQC_OK && public_key_len != c.pk_len)
        rc = PQC_ERROR_INVALID_ARGUMENT;
    if (rc == PQC_OK)
        rc = check_public(&c, public_key);
    ctx_close(&c);
    if (rc != PQC_OK) return rc;

    body = ALGID_LEN + pqc_der_size(1 + public_key_len);
    need = pqc_der_size(body);
    rc = check_room(der, der_len, need);
    if (rc != PQC_OK || !der) return rc;

    o += pqc_der_put_header(der + o, PQC_DER_SEQUENCE, body);
    o += put_algid(der + o, a);
    o += pqc_der_put_header(der + o, PQC_DER_BIT_STRING, 1 + public_key_len);
    der[o++] = 0;   /* no unused bits */
    memcpy(der + o, public_key, public_key_len);
    *der_len = o + public_key_len;
    return PQC_OK;
}

pqc_status_t pqc_spki_decode(const uint8_t *der, size_t der_len,
                             const char **algorithm,
                             uint8_t *public_key, size_t *public_key_len)
{
    pqc_der_reader r, spki;
    const enc_alg_t *a;
    const uint8_t *bits;
    size_t bits_len;
    enc_ctx_t c;
    pqc_status_t rc;

    if (!der) return PQC_ERROR_INVALID_ARGUMENT;
    pqc_der_reader_init(&r, der, der_len);
    if (pqc_der_enter(&r, PQC_DER_SEQUENCE, &spki) != 0 || !pqc_der_at_end(&r))
        return PQC_ERROR_INVALID_ARGUMENT;
    rc = read_algid(&spki, &a);
    if (rc != PQC_OK) return rc;
    if (pqc_der_read(&spki, PQC_DER_BIT_STRING, &bits, &bits_len) != 0 ||
        !pqc_der_at_end(&spki) || bits_len < 1 || bits[0] != 0)
        return PQC_ERROR_INVALID_ARGUMENT;

    rc = ctx_open(&c, a);
    if (rc == PQC_OK && bits_len - 1 != c.pk_len)
        rc = PQC_ERROR_INVALID_ARGUMENT;
    if (rc == PQC_OK)
        rc = check_public(&c, bits + 1);
    ctx_close(&c);
    if (rc != PQC_OK) return rc;

    if (algorithm) *algorithm = a->name;
    return put_output(public_key, public_key_len, bits + 1, bits_len - 1);
}

/* ------------------------------------------------------------------ */
/* OneAsymmetricKey                                                     */
/* ------------------------------------------------------------------ */

/* Size of the privateKey OCTET STRING's contents. */
static size_t privkey_content_size(const enc_ctx_t *c, pqc_privkey_format_t f)
{
    if (c->alg->kind == KIND_SLHDSA)
        return c->sk_len;
    switch (f) {
    case PQC_PRIVKEY_SEED:
        return pqc_der_size(c->seed_len);
    case PQC_PRIVKEY_EXPANDED:
        return pqc_der_size(c->sk_len);
    default:
        return pqc_der_size(pqc_der_size(c->seed_len) + pqc_der_size(c->sk_len));
    }
}

pqc_status_t pqc_pkcs8_encode(const char *algorithm,
                              pqc_privkey_format_t format,
                              const uint8_t *seed, size_t seed_len,
                              const uint8_t *secret_key, size_t secret_key_len,
                              const uint8_t *public_key, size_t public_key_len,
                              uint8_t *der, size_t *der_len)
{
    const enc_alg_t *a = alg_by_name(algorithm);
    int want_seed = format == PQC_PRIVKEY_SEED || format == PQC_PRIVKEY_BOTH;
    int want_sk = format == PQC_PRIVKEY_EXPANDED || format == PQC_PRIVKEY_BOTH;
    uint8_t *sk = NULL, *pk = NULL;
    size_t pkc, body, need, o = 0;
    enc_ctx_t c;
    pqc_status_t rc;

    if (!a || !der_len || (!want_seed && !want_sk))
        return PQC_ERROR_INVALID_ARGUMENT;
    rc = ctx_open(&c, a);
    if (rc != PQC_OK) goto done;
    if (a->kind == KIND_SLHDSA && format != PQC_PRIVKEY_EXPANDED) {
        rc = PQC_ERROR_NOT_SUPPORTED;
        goto done;
    }
    if ((want_seed && (!seed || seed_len != c.seed_len)) ||
        (want_sk && (!secret_key || secret_key_len != c.sk_len)) ||
        (public_key && public_key_len != c.pk_len)) {
        rc = PQC_ERROR_INVALID_ARGUMENT;
        goto done;
    }

    sk = (uint8_t *)pqc_malloc(c.sk_len);
    pk = (uint8_t *)pqc_malloc(c.pk_len);
    if (!sk || !pk) {
        rc = PQC_ERROR_ALLOC;
        goto done;
    }
    rc = resolve_private(&c, want_seed ? seed : NULL,
                         want_sk ? secret_key : NULL, public_key, sk, pk);
    if (rc != PQC_OK) goto done;

    pkc = privkey_content_size(&c, format);
    body = 3 /* version */ + ALGID_LEN + pqc_der_size(pkc);
    if (public_key)
        body += pqc_der_size(1 + c.pk_len);
    need = pqc_der_size(body);
    rc = check_room(der, der_len, need);
    if (rc != PQC_OK || !der) goto done;

    o += pqc_der_put_header(der + o, PQC_DER_SEQUENCE, body);
    o += pqc_der_put_header(der + o, PQC_DER_INTEGER, 1);
    der[o++] = public_key ? 1 : 0;              /* v2 if publicKey present */
    o += put_algid(der + o, a);
    o += pqc_der_put_header(der + o, PQC_DER_OCTET_STRING, pkc);
    if (a->kind == KIND_SLHDSA) {
        memcpy(der + o, sk, c.sk_len);
        o += c.sk_len;
    } else {
        if (format == PQC_PRIVKEY_BOTH)
            o += pqc_der_put_header(der + o, PQC_DER_SEQUENCE,
                                    pqc_der_size(c.seed_len) +
                                    pqc_der_size(c.sk_len));
        if (want_seed) {
            o += pqc_der_put_header(der + o, format == PQC_PRIVKEY_SEED
                                    ? PQC_DER_CTX_0 : PQC_DER_OCTET_STRING,
                                    c.seed_len);
            memcpy(der + o, seed, c.seed_len);
            o += c.seed_len;
        }
        if (want_sk) {
            o += pqc_der_put_header(der + o, PQC_DER_OCTET_STRING, c.sk_len);
            memcpy(der + o, sk, c.sk_len);
            o += c.sk_len;
        }
    }
    if (public_key) {
        o += pqc_der_put_header(der + o, PQC_DER_CTX_1, 1 + c.pk_len);
        der[o++] = 0;
        memcpy(der + o, pk, c.pk_len);
        o += c.pk_len;
    }
    *der_len = o;

done:
    if (sk) pqc_free(sk, c.sk_len);
    if (pk) pqc_free(pk, c.pk_len);
    ctx_close(&c);
    return rc;
}

pqc_status_t pqc_pkcs8_decode(const uint8_t *der, size_t der_len,
                              const char **algorithm,
                              pqc_privkey_format_t *format,
                              uint8_t *seed, size_t *seed_len,
                              uint8_t *secret_key, size_t *secret_key_len,
                              uint8_t *public_key, size_t *public_key_len)
{
    pqc_der_reader r, oak, pkr;
    const enc_alg_t *a;
    const uint8_t *priv, *s_in = NULL, *sk_in = NULL, *pk_in = NULL, *c0;
    size_t priv_len, s_len = 0, sk_len = 0, pk_in_len = 0, c0_len;
    unsigned int version;
    pqc_privkey_format_t fmt = PQC_PRIVKEY_EXPANDED;
    uint8_t *sk = NULL, *pk = NULL;
    enc_ctx_t c;
    pqc_status_t rc;

    memset(&c, 0, sizeof c);
    if (!der) return PQC_ERROR_INVALID_ARGUMENT;

    pqc_der_reader_init(&r, der, der_len);
    if (pqc_der_enter(&r, PQC_DER_SEQUENCE, &oak) != 0 || !pqc_der_at_end(&r) ||
        pqc_der_read_uint(&oak, &version) != 0 || version > 1)
        return PQC_ERROR_INVALID_ARGUMENT;
    rc = read_algid(&oak, &a);
    if (rc != PQC_OK) return rc;
    if (pqc_der_read(&oak, PQC_DER_OCTET_STRING, &priv, &priv_len) != 0)
        return PQC_ERROR_INVALID_ARGUMENT;
    /* attributes [0]: accepted, contents not interpreted */
    if (pqc_der_peek_tag(&oak) == PQC_DER_CTX_0_CONS &&
        pqc_der_read(&oak, PQC_DER_CTX_0_CONS, &c0, &c0_len) != 0)
        return PQC_ERROR_INVALID_ARGUMENT;
    /* publicKey [1]: only in v2 (RFC 5958 section 2) */
    if (pqc_der_peek_tag(&oak) == PQC_DER_CTX_1) {
        const uint8_t *bits;
        size_t bits_len;
        if (version != 1 ||
            pqc_der_read(&oak, PQC_DER_CTX_1, &bits, &bits_len) != 0 ||
            bits_len < 1 || bits[0] != 0)
            return PQC_ERROR_INVALID_ARGUMENT;
        pk_in = bits + 1;
        pk_in_len = bits_len - 1;   /* checked against the algorithm below */
    }
    if (!pqc_der_at_end(&oak))
        return PQC_ERROR_INVALID_ARGUMENT;

    rc = ctx_open(&c, a);
    if (rc != PQC_OK) goto done;
    rc = PQC_ERROR_INVALID_ARGUMENT;
    if (pk_in && pk_in_len != c.pk_len) goto done;

    /* The privateKey CHOICE, told apart by its tag alone. */
    if (a->kind == KIND_SLHDSA) {
        if (priv_len != c.sk_len) goto done;
        sk_in = priv;
        sk_len = priv_len;
    } else {
        pqc_der_reader_init(&pkr, priv, priv_len);
        switch (pqc_der_peek_tag(&pkr)) {
        case PQC_DER_CTX_0:
            if (pqc_der_read(&pkr, PQC_DER_CTX_0, &s_in, &s_len) != 0) goto done;
            fmt = PQC_PRIVKEY_SEED;
            break;
        case PQC_DER_OCTET_STRING:
            if (pqc_der_read(&pkr, PQC_DER_OCTET_STRING, &sk_in, &sk_len) != 0)
                goto done;
            fmt = PQC_PRIVKEY_EXPANDED;
            break;
        case PQC_DER_SEQUENCE: {
            pqc_der_reader both;
            if (pqc_der_enter(&pkr, PQC_DER_SEQUENCE, &both) != 0 ||
                pqc_der_read(&both, PQC_DER_OCTET_STRING, &s_in, &s_len) != 0 ||
                pqc_der_read(&both, PQC_DER_OCTET_STRING, &sk_in, &sk_len) != 0 ||
                !pqc_der_at_end(&both))
                goto done;
            fmt = PQC_PRIVKEY_BOTH;
            break;
        }
        default:
            goto done;
        }
        if (!pqc_der_at_end(&pkr) ||
            (s_in && s_len != c.seed_len) || (sk_in && sk_len != c.sk_len))
            goto done;
    }

    sk = (uint8_t *)pqc_malloc(c.sk_len);
    pk = (uint8_t *)pqc_malloc(c.pk_len);
    if (!sk || !pk) {
        rc = PQC_ERROR_ALLOC;
        goto done;
    }
    rc = resolve_private(&c, s_in, sk_in, pk_in, sk, pk);
    if (rc != PQC_OK) goto done;

    /* Report every size needed before failing on any one buffer. */
    {
        pqc_status_t r1 = put_output(seed, seed_len, s_in, s_in ? s_len : 0);
        pqc_status_t r2 = put_output(secret_key, secret_key_len, sk, c.sk_len);
        pqc_status_t r3 = put_output(public_key, public_key_len, pk, c.pk_len);
        rc = r1 != PQC_OK ? r1 : r2 != PQC_OK ? r2 : r3;
    }
    if (rc != PQC_OK) goto done;
    if (algorithm) *algorithm = a->name;
    if (format) *format = fmt;

done:
    if (sk) pqc_free(sk, c.sk_len);
    if (pk) pqc_free(pk, c.pk_len);
    ctx_close(&c);
    return rc;
}
