/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Stateful hash-based signatures against their RFCs.
 *
 *   test_kat_stateful_hbs tests/kat/xmss_sha2_10_256_rfc8391.txt
 *
 * LMS (RFC 8554): verification must reject a signature or public key in
 * which any of the four typecode fields has been changed (Algorithm 6
 * step 2, Algorithm 6a steps 2c and 2g).
 *
 * XMSS (RFC 8391): with SK_SEED, SK_PRF and PUB_SEED fed through the RNG
 * hook, key generation must reproduce the vector's public key
 * (OID || root || SEED), signing at idx_sig 0 must reproduce its
 * signature byte for byte, and the vector must verify.  A public key
 * with another OID must not verify, and a secret key without the OID
 * (as 0.3.1 wrote them) must be refused rather than signed with.
 *
 * Both problems, the vector and the reproduction this test is based on
 * were reported by Ying Zhang (https://neuzhangy.github.io/).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pqc/pqc.h"

static int failures;

static void check(int ok, const char *what)
{
    printf("  %s: %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok) failures++;
}

static void put32(uint8_t *b, uint32_t v)
{
    b[0] = (uint8_t)(v >> 24);
    b[1] = (uint8_t)(v >> 16);
    b[2] = (uint8_t)(v >> 8);
    b[3] = (uint8_t)v;
}

/* ------------------------------------------------------------------ */
/* LMS typecodes                                                        */
/* ------------------------------------------------------------------ */

static void test_lms_typecodes(void)
{
    /* q || LM-OTS signature (type || C || y[34]); the LMS type follows. */
    const size_t ots_end = 4 + 4 + 32 + 34 * 32;
    static const struct {
        const char *what;
        int in_pk;
        size_t off;
        uint32_t v;
    } cases[] = {
        {"signature LM-OTS typecode 4 -> 1 (N32_W1) rejected", 0, 4, 1},
        {"signature LM-OTS typecode 4 -> 0xFFFFFFFF rejected", 0, 4, 0xFFFFFFFFu},
        {"signature LMS typecode 6 -> 5 (M32_H5) rejected", 0, 0, 5},
        {"signature LMS typecode 6 -> 0 rejected", 0, 0, 0},
        {"public key LMS typecode 6 -> 7 (M32_H15) rejected", 1, 0, 7},
        {"public key LMS typecode 6 -> 0xDEADBEEF rejected", 1, 0, 0xDEADBEEFu},
        {"public key LM-OTS typecode 4 -> 3 (N32_W4) rejected", 1, 4, 3},
    };
    static const uint8_t msg[] = "LMS typecode test";
    PQC_SIG *s;
    uint8_t *pk, *sk, *sig, *pk2, *sig2;
    size_t pkn, skn, sgn, slen = 0, i;

    printf("LMS-SHA256-H10 typecodes (RFC 8554 Algorithm 6, 6a)\n");
    if (!pqc_sig_is_enabled(PQC_SIG_LMS_SHA256_H10)) {
        printf("  SKIP: LMS not in this build\n");
        return;
    }

    s = pqc_sig_new(PQC_SIG_LMS_SHA256_H10);
    pkn = pqc_sig_public_key_size(s);
    skn = pqc_sig_secret_key_size(s);
    sgn = pqc_sig_max_signature_size(s);
    pk = malloc(pkn); sk = malloc(skn); sig = malloc(sgn);
    pk2 = malloc(pkn); sig2 = malloc(sgn);
    if (!s || !pk || !sk || !sig || !pk2 || !sig2) {
        check(0, "allocation");
        goto out;
    }

    check(pqc_sig_keygen(s, pk, sk) == PQC_OK, "keygen");
    check(pqc_sig_sign_stateful(s, sig, &slen, msg, sizeof msg - 1, sk) == PQC_OK,
          "sign");
    check(pqc_sig_verify(s, msg, sizeof msg - 1, sig, slen, pk) == PQC_OK,
          "unmodified signature verifies");

    for (i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        size_t off = cases[i].off;
        if (!cases[i].in_pk && off == 0) off = ots_end; /* LMS type in sig */
        memcpy(pk2, pk, pkn);
        memcpy(sig2, sig, slen);
        put32((cases[i].in_pk ? pk2 : sig2) + off, cases[i].v);
        check(pqc_sig_verify(s, msg, sizeof msg - 1, sig2, slen, pk2) != PQC_OK,
              cases[i].what);
    }

    /* A secret key whose LMS typecode is for another height. */
    {
        uint8_t *sk2 = malloc(skn);
        size_t l2 = 0;
        if (sk2) {
            memcpy(sk2, sk, skn);
            put32(sk2 + 52, 7);
            check(pqc_sig_sign_stateful(s, sig2, &l2, msg, sizeof msg - 1, sk2)
                      == PQC_ERROR_INVALID_KEY,
                  "secret key with another LMS typecode refused");
            free(sk2);
        }
    }

out:
    free(pk); free(sk); free(sig); free(pk2); free(sig2);
    pqc_sig_free(s);
}

/* ------------------------------------------------------------------ */
/* XMSS against an RFC 8391 vector                                      */
/* ------------------------------------------------------------------ */

static uint8_t seeds[96];
static size_t seeds_pos;

static pqc_status_t seed_rng(uint8_t *buf, size_t len, void *ctx)
{
    (void)ctx;
    if (seeds_pos + len > sizeof seeds) return PQC_ERROR_RNG_FAILED;
    memcpy(buf, seeds + seeds_pos, len);
    seeds_pos += len;
    return PQC_OK;
}

/* Reads the next non-comment hex line; returns its length in bytes. */
static size_t read_hex_line(FILE *f, uint8_t *out, size_t cap)
{
    static char line[16384];
    while (fgets(line, sizeof line, f)) {
        size_t n, i;
        line[strcspn(line, "\r\n")] = 0;
        if (line[0] == '#' || line[0] == 0) continue;
        n = strlen(line) / 2;
        if (n > cap) return 0;
        for (i = 0; i < n; i++) {
            unsigned v;
            if (sscanf(line + 2 * i, "%2x", &v) != 1) return 0;
            out[i] = (uint8_t)v;
        }
        return n;
    }
    return 0;
}

static int test_xmss_rfc8391(const char *path)
{
    static uint8_t vpk[128], vmsg[256], vsig[4096];
    size_t vpkn, vmsgn, vsign;
    PQC_SIG *x;
    uint8_t *pk = NULL, *sk = NULL, *sig = NULL, *pk2 = NULL;
    size_t pkn, skn, sgn, slen = 0;
    FILE *f;

    printf("XMSS-SHA2_10_256 (RFC 8391) known answer\n");
    if (!pqc_sig_is_enabled(PQC_SIG_XMSS_SHA2_10_256)) {
        printf("  SKIP: XMSS not in this build\n");
        return 0;
    }

    f = fopen(path, "r");
    if (!f) {
        perror(path);
        return 77;
    }
    vpkn = read_hex_line(f, vpk, sizeof vpk);
    vmsgn = read_hex_line(f, vmsg, sizeof vmsg);
    vsign = read_hex_line(f, vsig, sizeof vsig);
    fclose(f);
    if (!vpkn || !vsign) {
        check(0, "vector file parses");
        return 0;
    }

    x = pqc_sig_new(PQC_SIG_XMSS_SHA2_10_256);
    pkn = pqc_sig_public_key_size(x);
    skn = pqc_sig_secret_key_size(x);
    sgn = pqc_sig_max_signature_size(x);
    pk = malloc(pkn); sk = malloc(skn); sig = malloc(sgn); pk2 = malloc(pkn);
    if (!x || !pk || !sk || !sig || !pk2) {
        check(0, "allocation");
        goto out;
    }

    check(pkn == 68 && vpkn == 68, "public key is OID || root || SEED (68 bytes)");
    check(pqc_sig_verify(x, vmsg, vmsgn, vsig, vsign, vpk) == PQC_OK,
          "RFC 8391 vector verifies");

    /* Key generation draws SK_SEED, SK_PRF, PUB_SEED in that order. */
    memset(seeds, 0xaa, 32);
    memset(seeds + 32, 0xbb, 32);
    memset(seeds + 64, 0xcc, 32);
    seeds_pos = 0;
    pqc_set_rng(seed_rng, NULL);
    check(pqc_sig_keygen(x, pk, sk) == PQC_OK, "keygen from fixed seeds");
    pqc_set_rng(NULL, NULL);
    check(pkn == vpkn && memcmp(pk, vpk, pkn) == 0,
          "public key matches the vector");

    check(pqc_sig_sign_stateful(x, sig, &slen, vmsg, vmsgn, sk) == PQC_OK,
          "sign at idx_sig 0");
    check(slen == vsign && memcmp(sig, vsig, slen) == 0,
          "signature matches the vector byte for byte");

    /* A public key carrying another OID (XMSS-SHA2_16_256). */
    memcpy(pk2, vpk, pkn);
    put32(pk2, 0x00000002);
    check(pqc_sig_verify(x, vmsg, vmsgn, vsig, vsign, pk2) != PQC_OK,
          "public key with OID 0x00000002 rejected");

    /* A 0.3.1-style secret key: no OID at offset 136. */
    {
        uint8_t *sk2 = malloc(skn);
        size_t l2 = 0;
        if (sk2) {
            memcpy(sk2, sk, skn);
            memset(sk2 + 136, 0, 4);
            check(pqc_sig_sign_stateful(x, sig, &l2, vmsg, vmsgn, sk2)
                      == PQC_ERROR_INVALID_KEY &&
                  memcmp(sk2, sk, 4) == 0,
                  "secret key without OID refused, index not advanced");
            free(sk2);
        }
    }

out:
    free(pk); free(sk); free(sig); free(pk2);
    pqc_sig_free(x);
    return 0;
}

int main(int argc, char **argv)
{
    int rc;

    if (argc != 2) {
        fprintf(stderr, "usage: %s xmss_sha2_10_256_rfc8391.txt\n", argv[0]);
        return 2;
    }
    if (pqc_init() != PQC_OK) {
        printf("pqc_init failed\n");
        return 1;
    }

    test_lms_typecodes();
    rc = test_xmss_rfc8391(argv[1]);
    if (rc == 77 && failures == 0) return 77;

    printf("%s: %d failure(s)\n", failures ? "FAILED" : "OK", failures);
    return failures ? 1 : 0;
}
