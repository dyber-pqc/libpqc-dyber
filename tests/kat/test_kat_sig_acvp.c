/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) against NIST's ACVP vectors.
 *
 *   test_kat_sig_acvp [--sample N] [--shard I/N] tests/kat/mldsa_acvp.txt
 *   test_kat_sig_acvp [--sample N] [--shard I/N] tests/kat/slhdsa_acvp.txt
 *
 * --sample N runs only the first N signing vectors of each kind (pure,
 * pre-hash, mu) per parameter set (key generation and verification always
 * run in full). --shard I/N runs every N-th of the vectors that would
 * otherwise run, starting with the I-th (0 <= I < N), so that ctest can
 * run the slow SLH-DSA file as N tests in parallel. SLH-DSA signing is slow -- the 456 vectors take minutes in
 * an optimised build and far longer in a debug or sanitizer build -- so
 * ctest runs a sample and the CI known-answer job runs everything.
 *
 * The vector files are converted from usnistgov/ACVP-Server by
 * tests/kat/tools/acvp_sig_to_kat.py; their headers give the source
 * commit and file hashes, count the vectors of each kind, and count the
 * ACVP groups that cannot be run because libpqc-dyber has no API for them
 * (SLH-DSA's internal interface).
 *
 *   keygen     key generation from the seed(s)          -> pk, sk
 *   siggen     pqc_sig_sign_ctx(sk, msg, ctx)            -> signature
 *              (deterministic and hedged)
 *   sigver     pqc_sig_verify_ctx(pk, msg, ctx, sig)     -> accept / reject
 *   siggen-ph  pqc_sig_sign_prehash(sk, msg, ctx, PH)    -> signature, and
 *              pqc_sig_sign_digest(sk, PH(msg), ctx, PH) -> same signature
 *              (HashML-DSA, HashSLH-DSA)
 *   sigver-ph  pqc_sig_verify_prehash(pk, msg, ctx, PH, sig) and
 *              pqc_sig_verify_digest(pk, PH(msg), ...)   -> accept / reject
 *   siggen-mu  pqc_sig_sign_mu(sk, mu)                   -> signature
 *   sigver-mu  pqc_sig_verify_mu(pk, mu, sig)            -> accept / reject
 *              (ML-DSA external mu; also ML-DSA's internal interface, with
 *              mu computed by the converter from pk and the message)
 *
 * Seeds and signing randomness are fed through the RNG hook, and a test
 * fails if the library draws a different number of bytes than the
 * standard says (ML-DSA: 32 for xi, 32 for rnd; SLH-DSA: 3n for
 * SK.seed || SK.prf || PK.seed, n for opt_rand).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pqc/pqc.h"
#include "core/common/hash/sha2.h"
#include "core/common/hash/sha3.h"

/* ACVP hashAlg names of the pre-hash functions. */
static const struct {
    const char *name;
    pqc_prehash_t id;
} prehash_names[] = {
    { "SHA2-224", PQC_PREHASH_SHA2_224 },
    { "SHA2-256", PQC_PREHASH_SHA2_256 },
    { "SHA2-384", PQC_PREHASH_SHA2_384 },
    { "SHA2-512", PQC_PREHASH_SHA2_512 },
    { "SHA2-512/224", PQC_PREHASH_SHA2_512_224 },
    { "SHA2-512/256", PQC_PREHASH_SHA2_512_256 },
    { "SHA3-224", PQC_PREHASH_SHA3_224 },
    { "SHA3-256", PQC_PREHASH_SHA3_256 },
    { "SHA3-384", PQC_PREHASH_SHA3_384 },
    { "SHA3-512", PQC_PREHASH_SHA3_512 },
    { "SHAKE-128", PQC_PREHASH_SHAKE128 },
    { "SHAKE-256", PQC_PREHASH_SHAKE256 },
};

static int prehash_by_name(const char *name, pqc_prehash_t *id)
{
    size_t i;
    for (i = 0; i < sizeof prehash_names / sizeof prehash_names[0]; i++)
        if (strcmp(prehash_names[i].name, name) == 0) {
            *id = prehash_names[i].id;
            return 1;
        }
    return 0;
}

/* PH(msg) for the digest entry points, from the library's hash functions
 * directly. Returns the digest length. */
static size_t prehash_digest(pqc_prehash_t id, uint8_t out[64],
                             const uint8_t *m, size_t n)
{
    switch (id) {
    case PQC_PREHASH_SHA2_224:     pqc_sha224(out, m, n); return 28;
    case PQC_PREHASH_SHA2_256:     pqc_sha256(out, m, n); return 32;
    case PQC_PREHASH_SHA2_384:     pqc_sha384(out, m, n); return 48;
    case PQC_PREHASH_SHA2_512:     pqc_sha512(out, m, n); return 64;
    case PQC_PREHASH_SHA2_512_224: pqc_sha512_224(out, m, n); return 28;
    case PQC_PREHASH_SHA2_512_256: pqc_sha512_256(out, m, n); return 32;
    case PQC_PREHASH_SHA3_224:     pqc_sha3_224(out, m, n); return 28;
    case PQC_PREHASH_SHA3_256:     pqc_sha3_256(out, m, n); return 32;
    case PQC_PREHASH_SHA3_384:     pqc_sha3_384(out, m, n); return 48;
    case PQC_PREHASH_SHA3_512:     pqc_sha3_512(out, m, n); return 64;
    case PQC_PREHASH_SHAKE128:     pqc_shake128(out, 32, m, n); return 32;
    case PQC_PREHASH_SHAKE256:     pqc_shake256(out, 64, m, n); return 64;
    }
    return 0;
}

static uint8_t rng_buf[128];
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

typedef struct { int run, failed; } tally_t;

enum { K_KEYGEN, K_SIGGEN, K_SIGVER, K_SIGGEN_PH, K_SIGVER_PH,
       K_SIGGEN_MU, K_SIGVER_MU, K_SEEDGEN, K_COUNT };
static const char *names[K_COUNT] = {
    "keygen", "siggen", "sigver", "siggen-ph", "sigver-ph",
    "siggen-mu", "sigver-mu",
    "seedgen"   /* not a line type: the keygen vectors again, through
                 * pqc_sig_keygen_from_seed() */
};
/* Number of fields on each kind of line, including the kind. */
static const int nfields[K_COUNT] = { 6, 8, 8, 9, 9, 8, 8, 6 };

/* Signing vectors seen so far per kind and algorithm, for --sample. */
static struct { char key[64]; int n; } seen[128];

static int take_sample(const char *kind, const char *alg, int limit)
{
    char key[64];
    int i;
    if (limit <= 0) return 1;
    snprintf(key, sizeof key, "%s %s", kind, alg);
    for (i = 0; i < 128 && seen[i].key[0]; i++)
        if (strcmp(seen[i].key, key) == 0)
            return ++seen[i].n <= limit;
    if (i < 128) {
        snprintf(seen[i].key, sizeof seen[i].key, "%s", key);
        seen[i].n = 1;
    }
    return 1;
}

static void record(tally_t *t, int ok, const char *kind, const char *alg,
                   const char *tc, const char *why)
{
    t->run++;
    if (!ok) {
        t->failed++;
        if (t->failed <= 20)
            printf("  FAIL  %s %s tcId %s: %s\n", kind, alg, tc, why);
    }
}

static void queue_rng(const uint8_t *r, size_t lr)
{
    memcpy(rng_buf, r, lr);
    rng_len = lr; rng_pos = 0; rng_overrun = 0;
}

static int drew_exactly(pqc_status_t rc, size_t lr)
{
    return rc == PQC_OK && !rng_overrun && rng_pos == lr;
}

int main(int argc, char **argv)
{
    tally_t tally[K_COUNT];
    char *line = NULL;
    size_t cap = 0;
    FILE *f;
    int i, total_run = 0, total_failed = 0, sample = 0, skipped = 0;
    int shard = 0, nshards = 1, bad_args = 0;
    unsigned long vec = 0;
    const char *path = NULL;

    memset(tally, 0, sizeof tally);
    for (i = 1; i < argc && !bad_args; i++) {
        if (strcmp(argv[i], "--sample") == 0 && i + 1 < argc) {
            sample = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--shard") == 0 && i + 1 < argc) {
            if (sscanf(argv[++i], "%d/%d", &shard, &nshards) != 2 ||
                nshards < 1 || shard < 0 || shard >= nshards)
                bad_args = 1;
        } else if (i == argc - 1 && argv[i][0] != '-') {
            path = argv[i];
        } else {
            bad_args = 1;
        }
    }
    if (bad_args || !path) {
        fprintf(stderr, "usage: %s [--sample N] [--shard I/N] VECTOR_FILE\n",
                argv[0]);
        return 2;
    }
    f = fopen(path, "r");
    if (!f) { perror(path); return 2; }
    if (pqc_init() != PQC_OK) return 2;
    pqc_set_rng(queued_rng, NULL);

    while (read_line(f, &line, &cap)) {
        char *tok[10];
        int nt = 0, kind;
        PQC_SIG *sig;
        char *s;

        if (line[0] == '#') {
            if (strncmp(line, "# not converted", 15) == 0 ||
                strncmp(line, "# converted", 11) == 0 ||
                strncmp(line, "# ML-DSA", 8) == 0 ||
                strncmp(line, "# SLH-DSA", 9) == 0)
                printf("%s", line);
            continue;
        }
        if (line[0] == '\n' || line[0] == '\r') continue;
        for (s = strtok(line, " \r\n"); s && nt < 10; s = strtok(NULL, " \r\n"))
            tok[nt++] = s;
        for (kind = 0; kind < K_COUNT; kind++)
            if (nt && strcmp(tok[0], names[kind]) == 0) break;
        if (kind == K_COUNT || nt < 4) {
            printf("  FAIL  malformed line\n");
            total_failed++;
            continue;
        }
        if ((kind == K_SIGGEN || kind == K_SIGGEN_PH || kind == K_SIGGEN_MU) &&
            !take_sample(tok[0], tok[1], sample)) {
            skipped++;
            continue;
        }
        if (vec++ % (unsigned long)nshards != (unsigned long)shard)
            continue;                   /* another shard's vector */
        sig = pqc_sig_new(tok[1]);
        if (!sig) continue;     /* not in this build */

        {
            size_t pkl = pqc_sig_public_key_size(sig);
            size_t skl = pqc_sig_secret_key_size(sig);
            size_t sgl = pqc_sig_max_signature_size(sig);
            uint8_t *pk = malloc(pkl), *sk = malloc(skl), *sg = malloc(sgl);
            uint8_t *a = NULL, *m = NULL, *c = NULL, *r = NULL;
            size_t la = 0, lm = 0, lc = 0, lr = 0, outlen = 0;
            const char *kn = names[kind], *tc = tok[2];
            tally_t *t = &tally[kind];
            pqc_prehash_t ph = PQC_PREHASH_SHA2_256;
            uint8_t dg[64];
            size_t dgl = 0;
            pqc_status_t rc;

            if (nt != nfields[kind] ||
                ((kind == K_SIGGEN_PH || kind == K_SIGVER_PH) &&
                 !prehash_by_name(tok[6], &ph))) {
                record(t, 0, kn, tok[1], tc, "bad vector");
                goto next;
            }

            switch (kind) {
            case K_KEYGEN: /* keygen ALG TCID RNG H(pk) H(sk) */
                r = unhex(tok[3], &lr);
                if (!r || lr > sizeof rng_buf) {
                    record(t, 0, kn, tok[1], tc, "bad vector");
                    break;
                }
                queue_rng(r, lr);
                rc = pqc_sig_keygen(sig, pk, sk);
                if (!drew_exactly(rc, lr))
                    record(t, 0, kn, tok[1], tc,
                           "did not draw exactly the specified seed bytes");
                else if (!same_sha256(pk, pkl, tok[4]))
                    record(t, 0, kn, tok[1], tc, "pk differs");
                else
                    record(t, same_sha256(sk, skl, tok[5]), kn, tok[1], tc,
                           "sk differs");

                /* The same vector through the seed API: the seed is given
                 * directly and nothing may be drawn from the RNG. */
                {
                    tally_t *ts = &tally[K_SEEDGEN];
                    const char *ks = names[K_SEEDGEN];
                    rng_len = 0; rng_pos = 0; rng_overrun = 0;
                    memset(pk, 0, pkl);
                    memset(sk, 0, skl);
                    if (pqc_sig_seed_size(sig) != lr)
                        record(ts, 0, ks, tok[1], tc,
                               "pqc_sig_seed_size() differs from the ACVP seed");
                    else if (pqc_sig_keygen_from_seed(sig, pk, sk, r, lr) != PQC_OK ||
                             rng_pos != 0 || rng_overrun)
                        record(ts, 0, ks, tok[1], tc,
                               "keygen_from_seed failed or drew from the RNG");
                    else if (!same_sha256(pk, pkl, tok[4]))
                        record(ts, 0, ks, tok[1], tc, "pk differs");
                    else if (!same_sha256(sk, skl, tok[5]))
                        record(ts, 0, ks, tok[1], tc, "sk differs");
                    else
                        record(ts,
                               pqc_sig_keygen_from_seed(sig, pk, sk, r, lr - 1) ==
                                   PQC_ERROR_INVALID_ARGUMENT,
                               ks, tok[1], tc, "a short seed was not rejected");
                }
                break;

            case K_SIGGEN:    /* siggen    ALG TCID sk msg ctx RNG H(sig) */
            case K_SIGGEN_PH: /* siggen-ph ALG TCID sk msg ctx PH RNG H(sig) */
            {
                const char *rng_hex = tok[kind == K_SIGGEN ? 6 : 7];
                const char *want = tok[kind == K_SIGGEN ? 7 : 8];
                a = unhex(tok[3], &la);
                m = unhex(tok[4], &lm);
                c = unhex(tok[5], &lc);
                r = unhex(rng_hex, &lr);
                if (!a || !m || !c || !r || la != skl || lr > sizeof rng_buf) {
                    record(t, 0, kn, tok[1], tc, "bad vector");
                    break;
                }
                queue_rng(r, lr);
                if (kind == K_SIGGEN)
                    rc = pqc_sig_sign_ctx(sig, sg, &outlen, m, lm, c, lc, a);
                else
                    rc = pqc_sig_sign_prehash(sig, sg, &outlen, m, lm, c, lc,
                                              ph, a);
                if (!drew_exactly(rc, lr)) {
                    record(t, 0, kn, tok[1], tc,
                           "did not draw exactly the specified randomness");
                    break;
                }
                if (!same_sha256(sg, outlen, want)) {
                    record(t, 0, kn, tok[1], tc, "signature differs");
                    break;
                }
                if (kind == K_SIGGEN_PH) {
                    /* The same signature from a caller-computed digest. */
                    dgl = prehash_digest(ph, dg, m, lm);
                    queue_rng(r, lr);
                    rc = pqc_sig_sign_digest(sig, sg, &outlen, dg, dgl, c, lc,
                                             ph, a);
                    if (!drew_exactly(rc, lr) || !same_sha256(sg, outlen, want)) {
                        record(t, 0, kn, tok[1], tc,
                               "pqc_sig_sign_digest gives another signature");
                        break;
                    }
                }
                record(t, 1, kn, tok[1], tc, "");
                break;
            }

            case K_SIGVER:    /* sigver    ALG TCID pk msg ctx sig PASS */
            case K_SIGVER_PH: /* sigver-ph ALG TCID pk msg ctx PH sig PASS */
            {
                int expect, ok;
                a = unhex(tok[3], &la);
                m = unhex(tok[4], &lm);
                c = unhex(tok[5], &lc);
                r = unhex(tok[kind == K_SIGVER ? 6 : 7], &lr);
                if (!a || !m || !c || !r || la != pkl) {
                    record(t, 0, kn, tok[1], tc, "bad vector");
                    break;
                }
                expect = atoi(tok[kind == K_SIGVER ? 7 : 8]);
                if (kind == K_SIGVER) {
                    rc = pqc_sig_verify_ctx(sig, m, lm, c, lc, r, lr, a);
                    ok = (rc == PQC_OK) == (expect == 1);
                } else {
                    pqc_status_t rc2;
                    rc = pqc_sig_verify_prehash(sig, m, lm, c, lc, ph, r, lr, a);
                    dgl = prehash_digest(ph, dg, m, lm);
                    rc2 = pqc_sig_verify_digest(sig, dg, dgl, c, lc, ph, r, lr, a);
                    ok = (rc == PQC_OK) == (expect == 1) && rc2 == rc;
                }
                record(t, ok, kn, tok[1], tc,
                       expect ? "valid signature rejected"
                              : "invalid signature accepted");
                break;
            }

            case K_SIGGEN_MU: /* siggen-mu ALG TCID sk mu RNG H(sig) FROM */
                a = unhex(tok[3], &la);
                m = unhex(tok[4], &lm);
                r = unhex(tok[5], &lr);
                if (!a || !m || !r || la != skl || lm != PQC_SIG_MU_BYTES ||
                    lr > sizeof rng_buf) {
                    record(t, 0, kn, tok[1], tc, "bad vector");
                    break;
                }
                queue_rng(r, lr);
                rc = pqc_sig_sign_mu(sig, sg, &outlen, m, lm, a);
                if (!drew_exactly(rc, lr))
                    record(t, 0, kn, tok[1], tc,
                           "did not draw exactly the specified randomness");
                else
                    record(t, same_sha256(sg, outlen, tok[6]), kn, tok[1], tc,
                           strcmp(tok[7], "internal") == 0
                               ? "signature differs (internal interface)"
                               : "signature differs (external mu)");
                break;

            case K_SIGVER_MU: { /* sigver-mu ALG TCID pk mu sig PASS FROM */
                int expect;
                a = unhex(tok[3], &la);
                m = unhex(tok[4], &lm);
                r = unhex(tok[5], &lr);
                if (!a || !m || !r || la != pkl || lm != PQC_SIG_MU_BYTES) {
                    record(t, 0, kn, tok[1], tc, "bad vector");
                    break;
                }
                expect = atoi(tok[6]);
                rc = pqc_sig_verify_mu(sig, m, lm, r, lr, a);
                record(t, (rc == PQC_OK) == (expect == 1), kn, tok[1], tc,
                       expect ? "valid signature rejected"
                              : "invalid signature accepted");
                break;
            }
            }
        next:
            free(a); free(m); free(c); free(r);
            free(pk); free(sk); free(sg);
        }
        pqc_sig_free(sig);
    }
    fclose(f);
    free(line);
    pqc_set_rng(NULL, NULL);

    if (nshards > 1)
        printf("(--shard %d/%d: every %d-th vector, starting at #%d)\n",
               shard, nshards, nshards, shard);
    for (i = 0; i < K_COUNT; i++) {
        if (!tally[i].run) continue;
        printf("  %s  %-9s %d/%d\n", tally[i].failed ? "FAIL" : "PASS",
               names[i], tally[i].run - tally[i].failed, tally[i].run);
        total_failed += tally[i].failed;
        total_run += tally[i].run;
    }
    if (total_run == 0) {
        printf("not in this build\n");
        return 77;
    }
    printf("%d/%d passed\n", total_run - total_failed, total_run);
    if (skipped)
        printf("(--sample %d: %d signing vectors not run)\n", sample, skipped);
    return total_failed ? 1 : 0;
}
