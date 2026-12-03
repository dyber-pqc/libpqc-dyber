/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * The internal ML-KEM and ML-DSA entry points (core/kem/mlkem/mlkem.h,
 * core/sig/mldsa/mldsa.h) against NIST's ACVP vectors.
 *
 *   test_kat_internal_api MLKEM_ACVP MLDSA_ACVP MLDSA_ACVP_INTERNAL
 *
 * These are the functions that take their randomness as an argument --
 * seed-based key generation, Encaps_internal, Sign_internal, signing with
 * an external mu -- which the public API reaches only through the RNG
 * hook. The vectors are the same ACVP files the public-API tests use
 * (tests/kat/mlkem_acvp.txt, tests/kat/mldsa_acvp.txt; provenance in
 * their headers) plus tests/kat/mldsa_acvp_internal.txt, the ACVP
 * "internal interface" groups converted by
 * tests/kat/tools/acvp_mldsa_internal_to_kat.py from usnistgov/ACVP-Server
 * commit 975de31eb83d87039ec88934fdc47d8c312b892d:
 *
 *   ML-KEM  keygen   pqc_mlkem_keygen_derand(d || z)       -> ek, dk
 *           encap    pqc_mlkem_encaps_derand(ek, m)        -> c, K
 *           ekcheck  pqc_mlkem_encaps_derand on ek         -> accept/reject
 *   ML-DSA  keygen   pqc_mldsa_keygen_internal(xi)         -> pk, sk
 *           siggen   pqc_mldsa_sign_internal(sk, M', rnd)  -> signature
 *                    pqc_mldsa_sign_mu(sk, mu, rnd), and with rnd drawn
 *                    from the RNG hook
 *           sigver   pqc_mldsa_verify_internal / pqc_mldsa_verify_mu
 *
 * The RNG hook is set to fail while the deterministic functions run, so a
 * test also fails if one of them draws randomness it should not.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pqc/pqc.h"
#include "pqc/pqc_config.h"
#include "core/common/hash/sha2.h"
#ifdef PQC_ENABLE_KEM_MLKEM
#include "core/kem/mlkem/mlkem.h"
#endif
#ifdef PQC_ENABLE_SIG_MLDSA
#include "core/sig/mldsa/mldsa.h"
#endif

/* ------------------------------------------------------------------ */
/* RNG hook: hands out exactly the bytes queued, and counts misuse.     */
/* ------------------------------------------------------------------ */

static uint8_t rng_buf[64];
static size_t rng_len, rng_pos;
static int rng_overrun;

static pqc_status_t queued_rng(uint8_t *out, size_t len, void *ctx)
{
    (void)ctx;
    if (rng_pos + len > rng_len) {
        rng_overrun = 1;
        memset(out, 0, len);
        return PQC_ERROR_RNG_FAILED;
    }
    memcpy(out, rng_buf + rng_pos, len);
    rng_pos += len;
    return PQC_OK;
}

/* Nothing queued: any draw is an overrun. */
static void rng_none(void)
{
    rng_len = 0;
    rng_pos = 0;
    rng_overrun = 0;
}

/* ------------------------------------------------------------------ */
/* Parsing                                                              */
/* ------------------------------------------------------------------ */

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* "-" is the empty string. Returns NULL on malformed hex. */
static uint8_t *unhex(const char *s, size_t *len)
{
    size_t n, i;
    uint8_t *b;
    if (strcmp(s, "-") == 0) s = "";
    n = strlen(s);
    if (n % 2) return NULL;
    b = (uint8_t *)malloc(n / 2 + 1);
    if (!b) return NULL;
    for (i = 0; i < n / 2; i++) {
        int hi = hexval(s[2 * i]), lo = hexval(s[2 * i + 1]);
        if (hi < 0 || lo < 0) { free(b); return NULL; }
        b[i] = (uint8_t)(hi << 4 | lo);
    }
    *len = n / 2;
    return b;
}

static int same_sha256(const uint8_t *data, size_t len, const char *hex)
{
    uint8_t d[32];
    char got[65];
    int i;
    pqc_sha256(d, data, len);
    for (i = 0; i < 32; i++)
        snprintf(got + 2 * i, 3, "%02x", d[i]);
    return strcmp(got, hex) == 0;
}

/* Reads one line of any length; returns NULL at end of file. */
static char *read_line(FILE *f, char **buf, size_t *cap)
{
    size_t len = 0;
    if (!*buf) {
        *cap = 65536;
        *buf = (char *)malloc(*cap);
        if (!*buf) return NULL;
    }
    for (;;) {
        if (!fgets(*buf + len, (int)(*cap - len), f))
            return len ? *buf : NULL;
        len += strlen(*buf + len);
        if (len && (*buf)[len - 1] == '\n')
            return *buf;
        if (len + 1 >= *cap) {
            char *nb = (char *)realloc(*buf, *cap * 2);
            if (!nb) return NULL;
            *buf = nb;
            *cap *= 2;
        }
    }
}

/* Splits a line into at most max space-separated tokens. */
static int tokens(char *line, char **tok, int max)
{
    int n = 0;
    char *s;
    for (s = strtok(line, " \r\n"); s && n < max; s = strtok(NULL, " \r\n"))
        tok[n++] = s;
    return n;
}

typedef struct { const char *name; int run, failed; } tally_t;

static void record(tally_t *t, int ok, const char *alg, const char *tc,
                   const char *why)
{
    t->run++;
    if (!ok) {
        t->failed++;
        if (t->failed <= 20)
            printf("  FAIL  %s %s tcId %s: %s\n", t->name, alg, tc, why);
    }
}

static char *line;
static size_t cap;

/* ------------------------------------------------------------------ */
/* ML-KEM                                                               */
/* ------------------------------------------------------------------ */

#ifdef PQC_ENABLE_KEM_MLKEM
static const pqc_mlkem_params_t *mlkem_params(const char *set)
{
    if (strcmp(set, "512") == 0) return &PQC_MLKEM_512;
    if (strcmp(set, "768") == 0) return &PQC_MLKEM_768;
    if (strcmp(set, "1024") == 0) return &PQC_MLKEM_1024;
    return NULL;
}

static void run_mlkem(FILE *f, tally_t *t)
{
    static uint8_t pk[1568], sk[3168], ct[1568], ss[32], m0[32];

    while (read_line(f, &line, &cap)) {
        char *tok[8];
        int nt;
        const pqc_mlkem_params_t *p;
        uint8_t *a = NULL, *b = NULL, *c = NULL;
        size_t l1 = 0, l2 = 0, l3 = 0;
        pqc_status_t rc;

        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') continue;
        nt = tokens(line, tok, 8);
        if (nt < 4 || !(p = mlkem_params(tok[1]))) {
            record(&t[0], 0, "?", "?", "malformed line");
            continue;
        }
        rng_none();
        if (strcmp(tok[0], "keygen") == 0) {          /* d z H(ek) H(dk) */
            uint8_t coins[64];
            a = unhex(tok[3], &l1);
            b = unhex(tok[4], &l2);
            if (nt != 7 || !a || !b || l1 != 32 || l2 != 32) {
                record(&t[0], 0, p->name, tok[2], "bad vector");
            } else {
                memcpy(coins, a, 32);
                memcpy(coins + 32, b, 32);
                rc = pqc_mlkem_keygen_derand(p, pk, sk, coins);
                record(&t[0], rc == PQC_OK && !rng_overrun &&
                           same_sha256(pk, p->pk_bytes, tok[5]) &&
                           same_sha256(sk, p->sk_bytes, tok[6]),
                       p->name, tok[2], "ek or dk differs, or RNG used");
            }
        } else if (strcmp(tok[0], "encap") == 0) {    /* ek m H(c) K */
            a = unhex(tok[3], &l1);
            b = unhex(tok[4], &l2);
            c = unhex(tok[6], &l3);
            if (nt != 7 || !a || !b || !c || l1 != p->pk_bytes || l2 != 32 ||
                l3 != 32) {
                record(&t[1], 0, p->name, tok[2], "bad vector");
            } else {
                rc = pqc_mlkem_encaps_derand(p, ct, ss, a, b);
                record(&t[1], rc == PQC_OK && !rng_overrun &&
                           same_sha256(ct, p->ct_bytes, tok[5]) &&
                           memcmp(ss, c, 32) == 0,
                       p->name, tok[2], "c or K differs, or RNG used");
            }
        } else if (strcmp(tok[0], "ekcheck") == 0) {  /* ek PASS */
            int expect = atoi(tok[4]);
            a = unhex(tok[3], &l1);
            if (nt != 5 || !a || l1 != p->pk_bytes) {
                record(&t[2], 0, p->name, tok[2], "bad vector");
            } else {
                rc = pqc_mlkem_encaps_derand(p, ct, ss, a, m0);
                record(&t[2], !rng_overrun &&
                           (expect ? rc == PQC_OK : rc == PQC_ERROR_INVALID_KEY),
                       p->name, tok[2],
                       expect ? "valid ek rejected"
                              : "ek failing the modulus check was accepted");
            }
        }
        free(a); free(b); free(c);
    }
}
#endif /* PQC_ENABLE_KEM_MLKEM */

/* ------------------------------------------------------------------ */
/* ML-DSA                                                               */
/* ------------------------------------------------------------------ */

#ifdef PQC_ENABLE_SIG_MLDSA
static const pqc_mldsa_params_t *mldsa_params(const char *set)
{
    if (strcmp(set, "ML-DSA-44") == 0) return &PQC_MLDSA_44;
    if (strcmp(set, "ML-DSA-65") == 0) return &PQC_MLDSA_65;
    if (strcmp(set, "ML-DSA-87") == 0) return &PQC_MLDSA_87;
    return NULL;
}

/* keygen lines of tests/kat/mldsa_acvp.txt: keygen ALG TCID xi H(pk) H(sk) */
static void run_mldsa_keygen(FILE *f, tally_t *t)
{
    static uint8_t pk[2592], sk[4896];

    while (read_line(f, &line, &cap)) {
        char *tok[8];
        int nt;
        const pqc_mldsa_params_t *p;
        uint8_t *xi;
        size_t lx = 0;
        pqc_status_t rc;

        if (strncmp(line, "keygen ", 7) != 0) continue;
        nt = tokens(line, tok, 8);
        if (nt != 6 || !(p = mldsa_params(tok[1]))) {
            record(t, 0, "?", "?", "malformed line");
            continue;
        }
        xi = unhex(tok[3], &lx);
        if (!xi || lx != 32) {
            record(t, 0, tok[1], tok[2], "bad vector");
        } else {
            rng_none();
            rc = pqc_mldsa_keygen_internal(p, pk, sk, xi);
            record(t, rc == PQC_OK && !rng_overrun &&
                       same_sha256(pk, p->pk_bytes, tok[4]) &&
                       same_sha256(sk, p->sk_bytes, tok[5]),
                   tok[1], tok[2], "pk or sk differs, or RNG used");
        }
        free(xi);
    }
}

/* tests/kat/mldsa_acvp_internal.txt */
static void run_mldsa_internal(FILE *f, tally_t *t)
{
    static uint8_t sig[4627];

    while (read_line(f, &line, &cap)) {
        char *tok[10];
        int nt, mu;
        const pqc_mldsa_params_t *p;
        uint8_t *a = NULL, *d = NULL, *r = NULL;
        size_t la = 0, ld = 0, lr = 0, siglen = 0;
        pqc_status_t rc;

        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') continue;
        nt = tokens(line, tok, 10);
        if (nt != 8 || !(p = mldsa_params(tok[1]))) {
            record(&t[0], 0, "?", "?", "malformed line");
            continue;
        }
        mu = strcmp(tok[3], "mu") == 0;
        a = unhex(tok[4], &la);
        d = unhex(tok[5], &ld);
        r = unhex(tok[6], &lr);

        if (strcmp(tok[0], "siggen") == 0) {    /* KIND sk data rnd H(sig) */
            if (!a || !d || !r || la != p->sk_bytes || lr != 32 ||
                (mu && ld != 64)) {
                record(&t[0], 0, tok[1], tok[2], "bad vector");
            } else {
                rng_none();
                if (mu)
                    rc = pqc_mldsa_sign_mu(p, sig, &siglen, d, r, a);
                else
                    rc = pqc_mldsa_sign_internal(p, sig, &siglen, d, ld,
                                                 NULL, 0, r, a);
                record(&t[0], rc == PQC_OK && !rng_overrun &&
                           siglen == p->sig_bytes &&
                           same_sha256(sig, siglen, tok[7]),
                       tok[1], tok[2], "signature differs, or RNG used");
                if (mu) {
                    /* Hedged: rnd from the RNG hook, in one 32-byte draw. */
                    memcpy(rng_buf, r, 32);
                    rng_len = 32; rng_pos = 0; rng_overrun = 0;
                    rc = pqc_mldsa_sign_mu(p, sig, &siglen, d, NULL, a);
                    record(&t[0], rc == PQC_OK && !rng_overrun &&
                               rng_pos == 32 &&
                               same_sha256(sig, siglen, tok[7]),
                           tok[1], tok[2],
                           "signature with rnd from the RNG differs");
                }
            }
        } else if (strcmp(tok[0], "sigver") == 0) { /* KIND pk data sig PASS */
            int expect = atoi(tok[7]);
            if (!a || !d || !r || la != p->pk_bytes || (mu && ld != 64)) {
                record(&t[1], 0, tok[1], tok[2], "bad vector");
            } else {
                rng_none();
                if (mu)
                    rc = pqc_mldsa_verify_mu(p, d, r, lr, a);
                else
                    rc = pqc_mldsa_verify_internal(p, d, ld, NULL, 0, r, lr, a);
                record(&t[1], !rng_overrun && (rc == PQC_OK) == (expect == 1),
                       tok[1], tok[2],
                       expect ? "valid signature rejected"
                              : "invalid signature accepted");
            }
        } else {
            record(&t[0], 0, tok[1], tok[2], "malformed line");
        }
        free(a); free(d); free(r);
    }
}
#endif /* PQC_ENABLE_SIG_MLDSA */

int main(int argc, char **argv)
{
    tally_t tally[] = {
        { "ML-KEM keygen_derand", 0, 0 },
        { "ML-KEM encaps_derand", 0, 0 },
        { "ML-KEM encaps_derand ekcheck", 0, 0 },
        { "ML-DSA keygen_internal", 0, 0 },
        { "ML-DSA sign_internal / sign_mu", 0, 0 },
        { "ML-DSA verify_internal / verify_mu", 0, 0 },
    };
    int i, total_run = 0, total_failed = 0;
    FILE *f;

    if (argc != 4) {
        fprintf(stderr, "usage: %s MLKEM_ACVP MLDSA_ACVP MLDSA_ACVP_INTERNAL\n",
                argv[0]);
        return 2;
    }
    if (pqc_init() != PQC_OK) return 2;
    pqc_set_rng(queued_rng, NULL);

#ifdef PQC_ENABLE_KEM_MLKEM
    f = fopen(argv[1], "r");
    if (!f) { perror(argv[1]); return 2; }
    run_mlkem(f, &tally[0]);
    fclose(f);
#endif
#ifdef PQC_ENABLE_SIG_MLDSA
    f = fopen(argv[2], "r");
    if (!f) { perror(argv[2]); return 2; }
    run_mldsa_keygen(f, &tally[3]);
    fclose(f);
    f = fopen(argv[3], "r");
    if (!f) { perror(argv[3]); return 2; }
    run_mldsa_internal(f, &tally[4]);
    fclose(f);
#endif
    (void)f;
    pqc_set_rng(NULL, NULL);
    free(line);

    printf("ML-KEM / ML-DSA internal entry points against NIST ACVP vectors\n");
    for (i = 0; i < (int)(sizeof tally / sizeof tally[0]); i++) {
        if (!tally[i].run) continue;
        printf("  %s  %-36s %d/%d\n", tally[i].failed ? "FAIL" : "PASS",
               tally[i].name, tally[i].run - tally[i].failed, tally[i].run);
        total_run += tally[i].run;
        total_failed += tally[i].failed;
    }
    if (total_run == 0) {
        printf("neither ML-KEM nor ML-DSA is in this build\n");
        return 77;
    }
    printf("%d/%d passed\n", total_run - total_failed, total_run);
    return total_failed ? 1 : 0;
}
