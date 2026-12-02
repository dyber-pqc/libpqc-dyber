/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * SubjectPublicKeyInfo / PKCS#8 encodings (include/pqc/encoding.h) and
 * seed-based key generation against the example keys published in
 *
 *   RFC 9935 Appendix C  ML-KEM-512/768/1024: seed, expanded and both
 *                        private keys, public keys, 4 inconsistent keys
 *   RFC 9881 Appendix C  ML-DSA-44/65/87: the same, 3 inconsistent keys
 *   RFC 9909 Appendix C  SLH-DSA-SHA2-128s public and private key
 *
 *   test_kat_key_encoding tests/kat/key_encoding_rfc.txt
 *
 * The vector file is extracted from the RFC text by
 * tests/kat/tools/rfc_key_examples.py; its header gives each RFC's URL
 * and SHA-256. For each example this checks that
 *
 *   - decoding succeeds and reports the algorithm and private-key format
 *     the (independent) Python parser read from the same bytes;
 *   - re-encoding what was decoded gives back the RFC's bytes exactly;
 *   - the seed, expanded and both forms and the public key of each
 *     parameter set describe one key pair, and the RFC's seed
 *     (00 01 02 ...) expands to it through pqc_*_keygen_from_seed();
 *   - each inconsistent example is rejected with PQC_ERROR_INVALID_KEY.
 *
 * It then checks strict-DER rejections (non-minimal lengths, trailing
 * data, parameters present, wrong versions and sizes, unused bits, ...),
 * truncations and bit flips, the buffer-size conventions, and a round
 * trip through every format for every algorithm in the build.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pqc/pqc.h"

static int failures, checks;

#define CHECK(cond, ...) do {                                         \
        checks++;                                                     \
        if (!(cond)) {                                                \
            failures++;                                               \
            printf("  FAIL  line %d: ", __LINE__);                    \
            printf(__VA_ARGS__);                                      \
            printf("\n");                                             \
        }                                                             \
    } while (0)

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static uint8_t *unhex(const char *s, size_t *len)
{
    size_t n = strlen(s), i;
    uint8_t *b;
    if (n % 2) return NULL;
    b = (uint8_t *)malloc(n / 2 ? n / 2 : 1);
    if (!b) return NULL;
    for (i = 0; i < n / 2; i++) {
        int hi = hexval(s[2 * i]), lo = hexval(s[2 * i + 1]);
        if (hi < 0 || lo < 0) { free(b); return NULL; }
        b[i] = (uint8_t)(hi << 4 | lo);
    }
    *len = n / 2;
    return b;
}

static const char *fmt_name(pqc_privkey_format_t f)
{
    return f == PQC_PRIVKEY_SEED ? "seed" :
           f == PQC_PRIVKEY_EXPANDED ? "expanded" :
           f == PQC_PRIVKEY_BOTH ? "both" : "?";
}

static int is_kem(const char *alg)
{
    return strncmp(alg, "ML-KEM", 6) == 0;
}

/* Sizes of an algorithm, or 0 if not in this build. */
static int alg_sizes(const char *alg, size_t *pkl, size_t *skl, size_t *seedl)
{
    if (is_kem(alg)) {
        PQC_KEM *k = pqc_kem_new(alg);
        if (!k) return 0;
        *pkl = pqc_kem_public_key_size(k);
        *skl = pqc_kem_secret_key_size(k);
        *seedl = pqc_kem_seed_size(k);
        pqc_kem_free(k);
    } else {
        PQC_SIG *s = pqc_sig_new(alg);
        if (!s) return 0;
        *pkl = pqc_sig_public_key_size(s);
        *skl = pqc_sig_secret_key_size(s);
        *seedl = pqc_sig_seed_size(s);
        pqc_sig_free(s);
    }
    return 1;
}

static pqc_status_t keygen_seed(const char *alg, uint8_t *pk, uint8_t *sk,
                                const uint8_t *seed, size_t seedl)
{
    pqc_status_t rc;
    if (is_kem(alg)) {
        PQC_KEM *k = pqc_kem_new(alg);
        rc = pqc_kem_keygen_from_seed(k, pk, sk, seed, seedl);
        pqc_kem_free(k);
    } else {
        PQC_SIG *s = pqc_sig_new(alg);
        rc = pqc_sig_keygen_from_seed(s, pk, sk, seed, seedl);
        pqc_sig_free(s);
    }
    return rc;
}

/* ------------------------------------------------------------------ */
/* What the RFC examples of one parameter set agree on                  */
/* ------------------------------------------------------------------ */

#define MAX_ALGS 24

typedef struct {
    char alg[32];
    uint8_t *pk, *sk, *seed;      /* from the private-key examples */
    uint8_t *spki_pk;             /* from the public-key example   */
    size_t pkl, skl, seedl;
    int formats_seen;             /* bit per pqc_privkey_format_t  */
} key_t_;

static key_t_ keys[MAX_ALGS];
static int nkeys;

static key_t_ *key_for(const char *alg)
{
    int i;
    for (i = 0; i < nkeys; i++)
        if (strcmp(keys[i].alg, alg) == 0) return &keys[i];
    if (nkeys == MAX_ALGS) return NULL;
    snprintf(keys[nkeys].alg, sizeof keys[nkeys].alg, "%s", alg);
    return &keys[nkeys++];
}

/* Records a value, or checks it equals the one recorded before. */
static void agree(uint8_t **slot, const uint8_t *v, size_t len,
                  const char *alg, const char *what)
{
    if (!*slot) {
        *slot = (uint8_t *)malloc(len);
        memcpy(*slot, v, len);
    } else {
        CHECK(memcmp(*slot, v, len) == 0,
              "%s: the %s differs between the RFC examples", alg, what);
    }
}

static void do_pkcs8(const char *alg, const char *label,
                     const uint8_t *der, size_t der_len)
{
    size_t pkl, skl, seedl, sl, kl, pl, l2;
    const char *got_alg = NULL;
    pqc_privkey_format_t fmt = 0;
    uint8_t *seed, *sk, *pk, *re;
    key_t_ *k;
    pqc_status_t rc;

    if (!alg_sizes(alg, &pkl, &skl, &seedl)) {
        printf("  skip  %s (not in this build)\n", alg);
        return;
    }
    seed = malloc(64);
    sk = malloc(skl);
    pk = malloc(pkl);
    sl = 64; kl = skl; pl = pkl;
    rc = pqc_pkcs8_decode(der, der_len, &got_alg, &fmt, seed, &sl,
                          sk, &kl, pk, &pl);
    CHECK(rc == PQC_OK, "%s %s: decode returned %d", alg, label, (int)rc);
    if (rc == PQC_OK) {
        CHECK(strcmp(got_alg, alg) == 0, "%s: decoded as %s", alg, got_alg);
        CHECK(strcmp(fmt_name(fmt), label) == 0,
              "%s: format %s, the RFC example is %s", alg, fmt_name(fmt), label);
        CHECK(kl == skl && pl == pkl, "%s %s: output sizes", alg, label);

        k = key_for(alg);
        if (!k) {
            CHECK(0, "too many algorithms");
            goto out;
        }
        k->pkl = pkl; k->skl = skl;
        k->formats_seen |= 1 << fmt;
        agree(&k->sk, sk, skl, alg, "expanded key");
        agree(&k->pk, pk, pkl, alg, "public key");
        if (fmt != PQC_PRIVKEY_EXPANDED) {
            CHECK(sl == seedl, "%s %s: seed length %u", alg, label, (unsigned)sl);
            agree(&k->seed, seed, sl, alg, "seed");
            k->seedl = sl;
        } else {
            CHECK(sl == 0, "%s %s: a seed reported for the expanded form", alg, label);
        }

        /* Re-encode in the same form: must be the RFC's bytes. */
        l2 = 0;
        rc = pqc_pkcs8_encode(alg, fmt, sl ? seed : NULL, sl,
                              fmt == PQC_PRIVKEY_SEED ? NULL : sk,
                              fmt == PQC_PRIVKEY_SEED ? 0 : skl,
                              NULL, 0, NULL, &l2);
        CHECK(rc == PQC_OK && l2 == der_len,
              "%s %s: size query gave %d, %u (want %u)", alg, label, (int)rc,
              (unsigned)l2, (unsigned)der_len);
        re = malloc(l2 ? l2 : 1);
        rc = pqc_pkcs8_encode(alg, fmt, sl ? seed : NULL, sl,
                              fmt == PQC_PRIVKEY_SEED ? NULL : sk,
                              fmt == PQC_PRIVKEY_SEED ? 0 : skl,
                              NULL, 0, re, &l2);
        CHECK(rc == PQC_OK && l2 == der_len && memcmp(re, der, der_len) == 0,
              "%s %s: re-encoding differs from the RFC", alg, label);
        free(re);
    }
out:
    free(seed); free(sk); free(pk);
}

static void do_spki(const char *alg, const uint8_t *der, size_t der_len)
{
    size_t pkl, skl, seedl, pl, l2;
    const char *got_alg = NULL;
    uint8_t *pk, *re;
    key_t_ *k;
    pqc_status_t rc;

    if (!alg_sizes(alg, &pkl, &skl, &seedl)) {
        printf("  skip  %s (not in this build)\n", alg);
        return;
    }
    pk = malloc(pkl);
    pl = pkl;
    rc = pqc_spki_decode(der, der_len, &got_alg, pk, &pl);
    CHECK(rc == PQC_OK && pl == pkl, "%s spki: decode returned %d", alg, (int)rc);
    if (rc == PQC_OK) {
        CHECK(strcmp(got_alg, alg) == 0, "%s spki: decoded as %s", alg, got_alg);
        k = key_for(alg);
        if (k)
            agree(&k->spki_pk, pk, pkl, alg, "SPKI public key");
        l2 = der_len + 16;
        re = malloc(l2);
        rc = pqc_spki_encode(alg, pk, pkl, re, &l2);
        CHECK(rc == PQC_OK && l2 == der_len && memcmp(re, der, der_len) == 0,
              "%s spki: re-encoding differs from the RFC", alg);
        free(re);
    }
    free(pk);
}

static void do_bad(const char *alg, const char *n,
                   const uint8_t *der, size_t der_len)
{
    size_t pkl, skl, seedl;
    pqc_status_t rc;

    if (!alg_sizes(alg, &pkl, &skl, &seedl)) {
        printf("  skip  %s (not in this build)\n", alg);
        return;
    }
    rc = pqc_pkcs8_decode(der, der_len, NULL, NULL, NULL, NULL,
                          NULL, NULL, NULL, NULL);
    CHECK(rc == PQC_ERROR_INVALID_KEY,
          "%s inconsistent example %s: decode returned %d, want %d",
          alg, n, (int)rc, (int)PQC_ERROR_INVALID_KEY);
}

/* After all lines: every form of a parameter set is one key pair. */
static void cross_check(void)
{
    int i;
    for (i = 0; i < nkeys; i++) {
        key_t_ *k = &keys[i];
        if (k->pk && k->spki_pk)
            CHECK(memcmp(k->pk, k->spki_pk, k->pkl) == 0,
                  "%s: the private keys' public key is not the SPKI example", k->alg);
        CHECK(k->pk && k->spki_pk, "%s: private and public examples both present",
              k->alg);
        if (k->seed) {
            uint8_t *pk = malloc(k->pkl), *sk = malloc(k->skl);
            size_t j;
            int counting = 1;
            /* RFC 9935 C.1 and RFC 9881 C.1: seed 000102...  */
            for (j = 0; j < k->seedl; j++)
                counting &= k->seed[j] == (uint8_t)j;
            CHECK(counting, "%s: the RFC seed is not 00 01 02 ...", k->alg);
            CHECK(keygen_seed(k->alg, pk, sk, k->seed, k->seedl) == PQC_OK &&
                  memcmp(pk, k->pk, k->pkl) == 0 &&
                  memcmp(sk, k->sk, k->skl) == 0,
                  "%s: keygen_from_seed(RFC seed) differs from the RFC keys", k->alg);
            CHECK(k->formats_seen == (1 << 1 | 1 << 2 | 1 << 3),
                  "%s: not all three formats seen", k->alg);
            free(pk); free(sk);
        }
        free(k->pk); free(k->sk); free(k->seed); free(k->spki_pk);
    }
}

/* ------------------------------------------------------------------ */
/* Strict DER                                                           */
/* ------------------------------------------------------------------ */

static pqc_status_t dec8(const uint8_t *d, size_t n)
{
    return pqc_pkcs8_decode(d, n, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
}

static pqc_status_t decspki(const uint8_t *d, size_t n)
{
    return pqc_spki_decode(d, n, NULL, NULL, NULL);
}

static void strict_der(void)
{
    /* RFC 9881 C.1.1.1: ML-DSA-44, seed format, 54 bytes. */
    static const uint8_t prefix[] = {
        0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86,
        0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11, 0x04, 0x22, 0x80, 0x20 };
    uint8_t good[54], buf[128], pk[1312];
    size_t i, n, pl;
    int bit;

    if (!pqc_sig_is_enabled("ML-DSA-44")) {
        printf("  skip  strict DER checks (ML-DSA-44 not in this build)\n");
        return;
    }
    memcpy(good, prefix, sizeof prefix);
    for (i = 0; i < 32; i++) good[sizeof prefix + i] = (uint8_t)i;
    CHECK(dec8(good, sizeof good) == PQC_OK, "the base key decodes");

    /* Trailing data, outside and inside the SEQUENCE. */
    memcpy(buf, good, sizeof good);
    buf[sizeof good] = 0;
    CHECK(dec8(buf, sizeof good + 1) == PQC_ERROR_INVALID_ARGUMENT, "trailing octet");
    buf[1] = 0x35;
    CHECK(dec8(buf, sizeof good + 1) == PQC_ERROR_INVALID_ARGUMENT,
          "an extra octet inside the SEQUENCE");

    /* Non-minimal length: 30 81 34 */
    buf[0] = 0x30; buf[1] = 0x81; buf[2] = 0x34;
    memcpy(buf + 3, good + 2, sizeof good - 2);
    CHECK(dec8(buf, sizeof good + 1) == PQC_ERROR_INVALID_ARGUMENT,
          "long-form length for 52");
    /* Indefinite length 30 80 ... 00 00 */
    buf[1] = 0x80;
    memcpy(buf + 2, good + 2, sizeof good - 2);
    buf[sizeof good] = 0; buf[sizeof good + 1] = 0;
    CHECK(dec8(buf, sizeof good + 2) == PQC_ERROR_INVALID_ARGUMENT,
          "indefinite length");

    /* Version 1 without publicKey is allowed; 2 is not; 00 00 not minimal. */
    memcpy(buf, good, sizeof good);
    buf[4] = 1;
    CHECK(dec8(buf, sizeof good) == PQC_OK, "v2 without publicKey");
    buf[4] = 2;
    CHECK(dec8(buf, sizeof good) == PQC_ERROR_INVALID_ARGUMENT, "version 2 (v3)");
    buf[0] = 0x30; buf[1] = 0x35; buf[2] = 0x02; buf[3] = 0x02; buf[4] = 0; buf[5] = 0;
    memcpy(buf + 6, good + 5, sizeof good - 5);
    CHECK(dec8(buf, sizeof good + 1) == PQC_ERROR_INVALID_ARGUMENT,
          "version encoded as 00 00");

    /* AlgorithmIdentifier with NULL parameters. */
    n = 0;
    buf[n++] = 0x30; buf[n++] = 0x36;
    memcpy(buf + n, good + 2, 3); n += 3;
    buf[n++] = 0x30; buf[n++] = 0x0d;
    memcpy(buf + n, good + 7, 11); n += 11;
    buf[n++] = 0x05; buf[n++] = 0x00;
    memcpy(buf + n, good + 18, sizeof good - 18); n += sizeof good - 18;
    CHECK(dec8(buf, n) == PQC_ERROR_INVALID_ARGUMENT, "NULL parameters");

    /* Unknown OID (2.16.840.1.101.3.4.3.16) and a different arc. */
    memcpy(buf, good, sizeof good);
    buf[17] = 0x10;
    CHECK(dec8(buf, sizeof good) == PQC_ERROR_NOT_SUPPORTED, "unknown OID");

    /* Seed of 31 bytes; seed with a constructed [0] tag. */
    memcpy(buf, good, sizeof good);
    buf[1] = 0x33; buf[19] = 0x21; buf[21] = 0x1f;
    CHECK(dec8(buf, sizeof good - 1) == PQC_ERROR_INVALID_ARGUMENT, "31-byte seed");
    memcpy(buf, good, sizeof good);
    buf[20] = 0xA0;
    CHECK(dec8(buf, sizeof good) == PQC_ERROR_INVALID_ARGUMENT, "seed tagged A0");
    buf[20] = 0x81;
    CHECK(dec8(buf, sizeof good) == PQC_ERROR_INVALID_ARGUMENT, "seed tagged [1]");

    /* Every truncation fails; no bit flip crashes or yields garbage. */
    for (i = 0; i < sizeof good; i++)
        CHECK(dec8(good, i) != PQC_OK, "truncated to %u octets", (unsigned)i);
    for (i = 0; i < sizeof good; i++) {
        for (bit = 0; bit < 8; bit++) {
            pqc_status_t rc;
            memcpy(buf, good, sizeof good);
            buf[i] ^= (uint8_t)(1 << bit);
            rc = dec8(buf, sizeof good);
            /* Only these flips leave a valid key: any in the seed itself,
             * version 0 -> 1, and OID arc 17 -> 19 (an ML-DSA-87 seed has
             * the same form). */
            CHECK((rc == PQC_OK) == (i >= 22 || (i == 4 && bit == 0) ||
                                     (i == 17 && bit == 1 &&
                                      pqc_sig_is_enabled("ML-DSA-87"))),
                  "bit %d of octet %u flipped: %d", bit, (unsigned)i, (int)rc);
        }
    }

    /* publicKey: needs v2, must match, unused-bits octet must be 0. */
    pl = sizeof pk;
    CHECK(pqc_pkcs8_decode(good, sizeof good, NULL, NULL, NULL, NULL,
                           NULL, NULL, pk, &pl) == PQC_OK && pl == sizeof pk,
          "public key from the seed");
    {
        uint8_t *d = malloc(2000), *d2 = malloc(2000);
        size_t dl = 2000, off;
        CHECK(pqc_pkcs8_encode("ML-DSA-44", PQC_PRIVKEY_SEED, good + 22, 32,
                               NULL, 0, pk, sizeof pk, d, &dl) == PQC_OK,
              "encode with publicKey");
        CHECK(d[6] == 1, "v2 written with publicKey");   /* 30 82 LL LL 02 01 */
        CHECK(dec8(d, dl) == PQC_OK, "decode with publicKey");
        memcpy(d2, d, dl);
        d2[6] = 0;
        CHECK(dec8(d2, dl) == PQC_ERROR_INVALID_ARGUMENT, "v1 with publicKey");
        off = dl - sizeof pk - 1;              /* the unused-bits octet */
        memcpy(d2, d, dl);
        d2[off] = 1;
        CHECK(dec8(d2, dl) == PQC_ERROR_INVALID_ARGUMENT, "publicKey unused bits");
        memcpy(d2, d, dl);
        d2[dl - 1] ^= 1;
        CHECK(dec8(d2, dl) == PQC_ERROR_INVALID_KEY, "publicKey of another key");
        free(d); free(d2);
    }

    /* SPKI: unused bits, trailing octet, truncations. */
    {
        uint8_t *s = malloc(1400), *s2 = malloc(1400);
        size_t sl = 1400;
        CHECK(pqc_spki_encode("ML-DSA-44", pk, sizeof pk, s, &sl) == PQC_OK,
              "spki encode");
        memcpy(s2, s, sl);
        s2[sl - sizeof pk - 1] = 1;
        CHECK(decspki(s2, sl) == PQC_ERROR_INVALID_ARGUMENT, "spki unused bits");
        memcpy(s2, s, sl);
        s2[sl] = 0;
        CHECK(decspki(s2, sl + 1) == PQC_ERROR_INVALID_ARGUMENT, "spki trailing octet");
        CHECK(decspki(s, sl - 1) == PQC_ERROR_INVALID_ARGUMENT, "spki short");
        for (i = 0; i < 24; i++)
            CHECK(decspki(s, i) != PQC_OK, "spki truncated to %u", (unsigned)i);
        /* A public key one byte short, with consistent lengths. */
        CHECK(pqc_spki_encode("ML-DSA-44", pk, sizeof pk - 1, s2, &sl) ==
              PQC_ERROR_INVALID_ARGUMENT, "spki encode, short key");
        free(s); free(s2);
    }
}

/* ML-KEM public keys must pass the FIPS 203 7.2 modulus check. */
static void mlkem_modulus(void)
{
    uint8_t seed[64], *pk, *sk, *der;
    size_t i, dl = 2000;

    if (!pqc_kem_is_enabled("ML-KEM-512")) return;
    pk = malloc(800); sk = malloc(1632); der = malloc(dl);
    for (i = 0; i < 64; i++) seed[i] = (uint8_t)(0xA0 + i);
    CHECK(keygen_seed("ML-KEM-512", pk, sk, seed, 64) == PQC_OK, "ML-KEM-512 keygen");
    pk[0] = 0xFF; pk[1] |= 0x0F;      /* first coefficient 4095 >= q */
    CHECK(pqc_spki_encode("ML-KEM-512", pk, 800, der, &dl) == PQC_ERROR_INVALID_KEY,
          "encoding an ek with a coefficient >= q");
    free(pk); free(sk); free(der);
}

/* ------------------------------------------------------------------ */
/* Round trip through every format, every algorithm in the build        */
/* ------------------------------------------------------------------ */

static const char *const all_algs[] = {
    "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024",
    "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
    "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-192s",
    "SLH-DSA-SHA2-192f", "SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256f",
    "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f", "SLH-DSA-SHAKE-192s",
    "SLH-DSA-SHAKE-192f", "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f",
};

static void round_trip(const char *alg)
{
    size_t pkl, skl, seedl, i, dl, need, sl, kl, pl;
    uint8_t seed[96], *pk, *sk, *der, *pk2, *sk2, seed2[96];
    int slh = strncmp(alg, "SLH-DSA", 7) == 0, f;
    const char *got;
    pqc_privkey_format_t fmt;
    pqc_status_t rc;

    if (!alg_sizes(alg, &pkl, &skl, &seedl)) return;
    CHECK(pqc_algorithm_oid(alg) != NULL, "%s has an OID", alg);
    CHECK(seedl > 0 && seedl <= sizeof seed, "%s seed size %u", alg, (unsigned)seedl);
    pk = malloc(pkl); sk = malloc(skl); pk2 = malloc(pkl); sk2 = malloc(skl);
    der = malloc(16384);
    for (i = 0; i < seedl; i++) seed[i] = (uint8_t)(7 * i + 1);
    CHECK(keygen_seed(alg, pk, sk, seed, seedl) == PQC_OK, "%s keygen_from_seed", alg);
    /* Wrong seed length is rejected. */
    CHECK(keygen_seed(alg, pk2, sk2, seed, seedl + 1) == PQC_ERROR_INVALID_ARGUMENT,
          "%s long seed", alg);

    dl = 16384;
    CHECK(pqc_spki_encode(alg, pk, pkl, der, &dl) == PQC_OK, "%s spki encode", alg);
    pl = pkl;
    CHECK(pqc_spki_decode(der, dl, &got, pk2, &pl) == PQC_OK && pl == pkl &&
          strcmp(got, alg) == 0 && memcmp(pk, pk2, pkl) == 0,
          "%s spki round trip", alg);

    for (f = PQC_PRIVKEY_SEED; f <= PQC_PRIVKEY_BOTH; f++) {
        int with_pk;
        if (slh && f != PQC_PRIVKEY_EXPANDED) {
            dl = 16384;
            CHECK(pqc_pkcs8_encode(alg, (pqc_privkey_format_t)f, seed, seedl, sk, skl,
                                   NULL, 0, der, &dl) == PQC_ERROR_NOT_SUPPORTED,
                  "%s: no %s form", alg, fmt_name((pqc_privkey_format_t)f));
            continue;
        }
        for (with_pk = 0; with_pk < 2; with_pk++) {
            /* size query, too small, then the real call */
            need = 0;
            rc = pqc_pkcs8_encode(alg, (pqc_privkey_format_t)f, seed, seedl, sk, skl,
                                  with_pk ? pk : NULL, with_pk ? pkl : 0, NULL, &need);
            CHECK(rc == PQC_OK && need > 0, "%s size query", alg);
            dl = need - 1;
            rc = pqc_pkcs8_encode(alg, (pqc_privkey_format_t)f, seed, seedl, sk, skl,
                                  with_pk ? pk : NULL, with_pk ? pkl : 0, der, &dl);
            CHECK(rc == PQC_ERROR_BUFFER_TOO_SMALL && dl == need,
                  "%s buffer one short: %d", alg, (int)rc);
            dl = 16384;
            rc = pqc_pkcs8_encode(alg, (pqc_privkey_format_t)f, seed, seedl, sk, skl,
                                  with_pk ? pk : NULL, with_pk ? pkl : 0, der, &dl);
            CHECK(rc == PQC_OK && dl == need, "%s %s encode: %d", alg,
                  fmt_name((pqc_privkey_format_t)f), (int)rc);

            sl = sizeof seed2; kl = skl; pl = pkl;
            memset(sk2, 0, skl); memset(pk2, 0, pkl);
            rc = pqc_pkcs8_decode(der, dl, &got, &fmt, seed2, &sl, sk2, &kl, pk2, &pl);
            CHECK(rc == PQC_OK && fmt == (pqc_privkey_format_t)f &&
                  strcmp(got, alg) == 0 && kl == skl && pl == pkl &&
                  memcmp(sk, sk2, skl) == 0 && memcmp(pk, pk2, pkl) == 0,
                  "%s %s%s round trip: %d", alg, fmt_name((pqc_privkey_format_t)f),
                  with_pk ? "+pk" : "", (int)rc);
            CHECK(f == PQC_PRIVKEY_EXPANDED ? sl == 0
                                            : (sl == seedl && memcmp(seed, seed2, sl) == 0),
                  "%s seed out", alg);
            /* Output too small: size reported. */
            kl = skl - 1;
            CHECK(pqc_pkcs8_decode(der, dl, NULL, NULL, NULL, NULL, sk2, &kl, NULL, NULL)
                      == PQC_ERROR_BUFFER_TOO_SMALL && kl == skl,
                  "%s decode into a short buffer", alg);
        }
    }

    /* A seed and an expanded key of different key pairs. */
    if (!slh) {
        uint8_t seed3[64];
        memcpy(seed3, seed, seedl);
        seed3[0] ^= 1;
        dl = 16384;
        CHECK(pqc_pkcs8_encode(alg, PQC_PRIVKEY_BOTH, seed3, seedl, sk, skl,
                               NULL, 0, der, &dl) == PQC_ERROR_INVALID_KEY,
              "%s encode both with a mismatched seed", alg);
    }
    /* An expanded key with one bit flipped in its secret part. */
    memcpy(sk2, sk, skl);
    sk2[slh ? 0 : skl / 3] ^= 0x10;
    dl = 16384;
    rc = pqc_pkcs8_encode(alg, PQC_PRIVKEY_EXPANDED, NULL, 0, sk2, skl,
                          NULL, 0, der, &dl);
    CHECK(rc == PQC_ERROR_INVALID_KEY, "%s corrupted expanded key: %d", alg, (int)rc);

    free(pk); free(sk); free(pk2); free(sk2); free(der);
}

/*
 * ML-KEM, ML-DSA and SLH-DSA have a seed; an algorithm whose seed size is
 * 0 refuses keygen_from_seed rather than ignoring the seed.
 */
static void seed_support(void)
{
    uint8_t seed[96] = {0}, pk[8], sk[8];
    int i;

    for (i = 0; i < pqc_kem_algorithm_count(); i++) {
        const char *n = pqc_kem_algorithm_name(i);
        PQC_KEM *k = pqc_kem_new(n);
        int std = strncmp(n, "ML-KEM-", 7) == 0 && !strchr(n, '+');
        if (!k) continue;
        if (std)
            CHECK(pqc_kem_seed_size(k) == 64, "%s seed size", n);
        if (pqc_kem_seed_size(k) == 0)
            CHECK(pqc_kem_keygen_from_seed(k, pk, sk, seed, 32) ==
                  PQC_ERROR_NOT_SUPPORTED, "%s keygen_from_seed", n);
        pqc_kem_free(k);
    }
    for (i = 0; i < pqc_sig_algorithm_count(); i++) {
        const char *n = pqc_sig_algorithm_name(i);
        PQC_SIG *s = pqc_sig_new(n);
        int std = (strncmp(n, "ML-DSA-", 7) == 0 || strncmp(n, "SLH-DSA-", 8) == 0) &&
                  !strchr(n, '+');
        if (!s) continue;
        if (std)
            CHECK(pqc_sig_seed_size(s) == (strncmp(n, "ML-DSA-", 7) == 0 ? 32 :
                                           pqc_sig_secret_key_size(s) / 4 * 3),
                  "%s seed size", n);
        if (pqc_sig_seed_size(s) == 0)
            CHECK(pqc_sig_keygen_from_seed(s, pk, sk, seed, 32) ==
                  PQC_ERROR_NOT_SUPPORTED, "%s keygen_from_seed", n);
        if (pqc_sig_is_stateful(s))
            CHECK(pqc_sig_seed_size(s) == 0, "%s: stateful, yet a seed", n);
        pqc_sig_free(s);
    }
    CHECK(pqc_kem_seed_size(NULL) == 0 && pqc_sig_seed_size(NULL) == 0, "NULL contexts");
    CHECK(pqc_kem_keygen_from_seed(NULL, pk, sk, seed, 64) == PQC_ERROR_INVALID_ARGUMENT,
          "NULL KEM context");
}

int main(int argc, char **argv)
{
    static char line[65536];
    FILE *f;
    size_t i;

    if (argc != 2) {
        fprintf(stderr, "usage: %s key_encoding_rfc.txt\n", argv[0]);
        return 2;
    }
    f = fopen(argv[1], "r");
    if (!f) { perror(argv[1]); return 2; }
    if (pqc_init() != PQC_OK) return 2;

    printf("Key encodings against the RFC 9935 / 9881 / 9909 examples\n");
    while (fgets(line, sizeof line, f)) {
        char *tok[4];
        int nt = 0;
        char *s;
        uint8_t *der;
        size_t dl = 0;

        if (line[0] == '#' || line[0] == '\n') continue;
        for (s = strtok(line, " \r\n"); s && nt < 4; s = strtok(NULL, " \r\n"))
            tok[nt++] = s;
        der = nt == 4 ? unhex(tok[3], &dl) : NULL;
        if (!der) {
            CHECK(0, "malformed vector line");
            continue;
        }
        if (strcmp(tok[0], "pkcs8") == 0)
            do_pkcs8(tok[1], tok[2], der, dl);
        else if (strcmp(tok[0], "spki") == 0)
            do_spki(tok[1], der, dl);
        else if (strcmp(tok[0], "bad") == 0)
            do_bad(tok[1], tok[2], der, dl);
        else
            CHECK(0, "unknown line type %s", tok[0]);
        free(der);
    }
    fclose(f);
    cross_check();
    printf("  %d RFC example checks, %d failures\n", checks, failures);

    strict_der();
    mlkem_modulus();
    seed_support();
    /*
     * Every encode and decode of an SLH-DSA key regenerates PK.root, which
     * for the "s" sets is a 2^8- or 2^9-leaf tree. The round trip makes a
     * dozen such calls (over 20 minutes under MemorySanitizer for
     * SHA2-128s alone), so the "s" sets run only if PQC_TEST_ALL_SLHDSA is
     * set. The encoding is the same for all twelve, and the RFC 9909
     * example above already decodes and re-encodes an SHA2-128s key.
     */
    for (i = 0; i < sizeof all_algs / sizeof all_algs[0]; i++) {
        const char *alg = all_algs[i];
        size_t n = strlen(alg);
        if (strncmp(alg, "SLH-DSA", 7) == 0 && alg[n - 1] == 's' &&
            !getenv("PQC_TEST_ALL_SLHDSA"))
            continue;
        round_trip(alg);
    }

    printf("%d checks, %d failures\n", checks, failures);
    if (nkeys == 0) {
        printf("none of the algorithms is in this build\n");
        return 77;
    }
    return failures ? 1 : 0;
}
