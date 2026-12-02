/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Statistical timing test in the style of dudect (Reparaz, Balasch and
 * Verbauwhede, "Dude, is my code constant time?", DATE 2017,
 * https://eprint.iacr.org/2016/1123).
 *
 *   test_dudect [--seconds S] [--only NAME-SUBSTRING]... [--tests LIST]
 *               [--report FILE] [--fail-above T] [--list]
 *
 * Each test times one operation on inputs from two classes, chosen at
 * random for every measurement, and compares the two timing
 * distributions with Welch's t-test. Inputs are prepared outside the
 * timed region and copied into the same buffers for both classes, so that
 * the classes differ only in the values the operation sees.
 *
 *   decaps-ct      decapsulation with a fixed key: one fixed valid
 *                  ciphertext (class 0) against a fresh valid ciphertext
 *                  each time (class 1). The decrypted message, which is
 *                  secret, differs.
 *   decaps-reject  a fresh valid ciphertext (class 0) against a fresh
 *                  ciphertext with one random bit flipped (class 1),
 *                  which decapsulation must reject implicitly without
 *                  showing it. A ciphertext refused outright on public
 *                  data (an invalid P-256 point) is left out.
 *   sign-msg       signing with a fixed key: a fixed message (class 0)
 *                  against a random message of the same length (class 1).
 *   sign-key       signing a fixed message: a fixed secret key (class 0)
 *                  against a key drawn from a pool of fresh keys (class 1).
 *
 * As in dudect, the test is run on all measurements and again on those
 * below each of 20 percentiles of the pooled distribution (cropping the
 * long tail that interrupts and frequency changes add), and the largest
 * |t| is reported. |t| below 4.5 is no evidence of a timing difference;
 * dudect treats |t| above 10 as a definite one. A large |t| says the two
 * classes take different time on this machine; it does not say why, and
 * a small one over few measurements says little. The slowest signers
 * (SLH-DSA "s" sets) get few measurements in the time allowed.
 *
 * Timing uses the time-stamp counter on x86 and clock_gettime() or
 * QueryPerformanceCounter() elsewhere.
 */

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "pqc/pqc.h"

#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
#  if defined(_MSC_VER)
#    include <intrin.h>
#  else
#    include <x86intrin.h>
#  endif
#  define DUDECT_TSC 1
#elif defined(_WIN32)
#  include <windows.h>
#endif

/* ------------------------------------------------------------------ */
/* Clocks                                                             */
/* ------------------------------------------------------------------ */

static uint64_t ticks(void)
{
#if defined(DUDECT_TSC)
    return (uint64_t)__rdtsc();
#elif defined(_WIN32)
    LARGE_INTEGER v;
    QueryPerformanceCounter(&v);
    return (uint64_t)v.QuadPart;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
#endif
}

static const char *ticks_unit(void)
{
#if defined(DUDECT_TSC)
    return "TSC ticks";
#elif defined(_WIN32)
    return "QPC ticks";
#else
    return "ns";
#endif
}

/* Processor time in seconds, for the time budget only. */
static double wall_seconds(void)
{
    return (double)clock() / CLOCKS_PER_SEC;
}

/* ------------------------------------------------------------------ */
/* Class selection and test inputs: a local xorshift generator, so that */
/* the library RNG is used only by the operations themselves.          */
/* ------------------------------------------------------------------ */

static uint64_t xs_state = 0x9e3779b97f4a7c15ULL;

static uint64_t xs_next(void)
{
    xs_state ^= xs_state << 13;
    xs_state ^= xs_state >> 7;
    xs_state ^= xs_state << 17;
    return xs_state;
}

static void xs_bytes(uint8_t *buf, size_t len)
{
    size_t i;
    for (i = 0; i < len; i++)
        buf[i] = (uint8_t)(xs_next() >> 56);
}

/* ------------------------------------------------------------------ */
/* Welch's t-test over all measurements and cropped subsets            */
/* ------------------------------------------------------------------ */

#define NCROP 20            /* cropped tests, as in dudect */
#define NTESTS (NCROP + 1)  /* plus the uncropped one */

typedef struct {
    double mean[2], m2[2], n[2];
} welch_t;

static void welch_push(welch_t *w, int cls, double x)
{
    double d;
    w->n[cls] += 1.0;
    d = x - w->mean[cls];
    w->mean[cls] += d / w->n[cls];
    w->m2[cls] += d * (x - w->mean[cls]);
}

static double welch_t_value(const welch_t *w)
{
    double v0, v1, den;
    if (w->n[0] < 2 || w->n[1] < 2)
        return 0.0;
    v0 = w->m2[0] / (w->n[0] - 1);
    v1 = w->m2[1] / (w->n[1] - 1);
    den = sqrt(v0 / w->n[0] + v1 / w->n[1]);
    if (den == 0.0)
        return 0.0;
    return (w->mean[0] - w->mean[1]) / den;
}

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

typedef struct {
    double max_t;        /* signed t of the test with the largest |t| */
    int crop;            /* 0 = uncropped, k = below the k-th percentile */
    uint64_t n0, n1;     /* measurements per class */
    uint64_t med0, med1; /* median per class */
} result_t;

static uint64_t median_of(const uint64_t *t, const uint8_t *cls, size_t n,
                          int which, uint64_t *scratch)
{
    size_t i, m = 0;
    for (i = 0; i < n; i++)
        if (cls[i] == which)
            scratch[m++] = t[i];
    if (m == 0)
        return 0;
    qsort(scratch, m, sizeof *scratch, cmp_u64);
    return scratch[m / 2];
}

/* Analyse n measurements (time t[i] of class cls[i]). */
static int analyse(const uint64_t *t, const uint8_t *cls, size_t n,
                   result_t *res)
{
    welch_t w[NTESTS];
    uint64_t thr[NTESTS];
    uint64_t *sorted;
    size_t i;
    int k;

    memset(w, 0, sizeof w);
    memset(res, 0, sizeof *res);
    sorted = (uint64_t *)malloc((n ? n : 1) * sizeof *sorted);
    if (!sorted)
        return -1;
    memcpy(sorted, t, n * sizeof *t);
    qsort(sorted, n, sizeof *sorted, cmp_u64);
    /* Percentiles 1 - 0.5^(10 (k+1) / NCROP), as dudect uses. */
    thr[0] = UINT64_MAX;
    for (k = 1; k < NTESTS; k++) {
        double p = 1.0 - pow(0.5, 10.0 * (double)k / NCROP);
        size_t idx = (size_t)(p * (double)n);
        thr[k] = n ? sorted[idx < n ? idx : n - 1] : 0;
    }

    for (i = 0; i < n; i++) {
        for (k = 0; k < NTESTS; k++)
            if (t[i] < thr[k] || k == 0)
                welch_push(&w[k], cls[i], (double)t[i]);
        if (cls[i]) res->n1++; else res->n0++;
    }

    res->crop = 0;
    res->max_t = welch_t_value(&w[0]);
    for (k = 1; k < NTESTS; k++) {
        double tk;
        /* As dudect: ignore subsets too small to say anything. */
        if (w[k].n[0] + w[k].n[1] < 100)
            continue;
        tk = welch_t_value(&w[k]);
        if (fabs(tk) > fabs(res->max_t)) {
            res->max_t = tk;
            res->crop = k;
        }
    }
    res->med0 = median_of(t, cls, n, 0, sorted);
    res->med1 = median_of(t, cls, n, 1, sorted);
    free(sorted);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Tests                                                              */
/* ------------------------------------------------------------------ */

#define MAX_MEASUREMENTS 4000000u
#define BATCH 32
#define WARMUP 4            /* measurements discarded at the start */
#define MIN_PER_CLASS 20    /* fewer than this says nothing */
#define KEY_POOL 16
#define MSG_LEN 32

typedef struct {
    const char *alg;
    const char *test;
    result_t r;
    int error;
} report_t;

static double opt_seconds = 30.0;

/* Storage for one test's measurements. */
static uint64_t *m_time;
static uint8_t *m_class;

static int kem_test(const char *name, int reject, result_t *res)
{
    PQC_KEM *kem = pqc_kem_new(name);
    size_t pk_len, sk_len, ct_len, ss_len, n = 0;
    uint8_t *pk = NULL, *sk = NULL, *ct_fixed = NULL, *ct_work = NULL;
    uint8_t *ct_tmp = NULL, *ss = NULL, *ss_ref = NULL;
    double start;
    int rc = -1, w;

    if (!kem)
        return -1;
    pk_len = pqc_kem_public_key_size(kem);
    sk_len = pqc_kem_secret_key_size(kem);
    ct_len = pqc_kem_ciphertext_size(kem);
    ss_len = pqc_kem_shared_secret_size(kem);
    pk = malloc(pk_len); sk = malloc(sk_len);
    ct_fixed = malloc(ct_len); ct_work = malloc(ct_len); ct_tmp = malloc(ct_len);
    ss = malloc(ss_len); ss_ref = malloc(ss_len);
    if (!pk || !sk || !ct_fixed || !ct_work || !ct_tmp || !ss || !ss_ref)
        goto out;
    if (pqc_kem_keygen(kem, pk, sk) != PQC_OK ||
        pqc_kem_encaps(kem, ct_fixed, ss_ref, pk) != PQC_OK)
        goto out;
    /* Functional check, so that a broken build is not timed. */
    if (pqc_kem_decaps(kem, ss, ct_fixed, sk) != PQC_OK ||
        memcmp(ss, ss_ref, ss_len) != 0) {
        fprintf(stderr, "%s: decapsulation does not match\n", name);
        goto out;
    }

    start = wall_seconds();
    for (w = 0; n < MAX_MEASUREMENTS; ) {
        int b;
        if (wall_seconds() - start > opt_seconds)
            break;
        for (b = 0; b < BATCH && n < MAX_MEASUREMENTS; b++) {
            int cls = (int)(xs_next() >> 63);
            uint64_t t0, t1;
            size_t bit;
            pqc_status_t drc;
            if (wall_seconds() - start > opt_seconds)
                break;
            /*
             * Prepare the input outside the timed region, doing the same
             * work for both classes (a fresh encapsulation, then a copy)
             * so that they leave the caches in the same state.
             */
            if (pqc_kem_encaps(kem, ct_tmp, ss_ref, pk) != PQC_OK)
                goto out;
            bit = (size_t)(xs_next() % (8 * (uint64_t)ct_len));
            memcpy(ct_work, (!reject && cls == 0) ? ct_fixed : ct_tmp, ct_len);
            if (reject)
                ct_work[bit / 8] ^= (uint8_t)((unsigned)cls << (bit % 8));
            t0 = ticks();
            drc = pqc_kem_decaps(kem, ss, ct_work, sk);
            t1 = ticks();
            if (w < WARMUP) { w++; continue; }
            /*
             * A ciphertext that decapsulation refuses outright (a P-256
             * point that is not on the curve, after a flip in the ECDH
             * part of ML-KEM-1024+P256) is rejected on public data, and
             * visibly. Leave those out: this test is about implicit
             * rejection, which must not show.
             */
            if (drc != PQC_OK)
                continue;
            m_time[n] = t1 - t0;
            m_class[n] = (uint8_t)cls;
            n++;
        }
    }
    rc = analyse(m_time, m_class, n, res);
out:
    free(pk);
    if (sk) { memset(sk, 0, sk_len); free(sk); }
    free(ct_fixed); free(ct_work); free(ct_tmp); free(ss); free(ss_ref);
    pqc_kem_free(kem);
    return rc;
}

static int sig_test(const char *name, int by_key, result_t *res)
{
    PQC_SIG *sig = pqc_sig_new(name);
    size_t pk_len, sk_len, s_max, n = 0, s_len = 0, k;
    uint8_t *pk = NULL, *sk_fixed = NULL, *sk_pool = NULL, *sk_work = NULL;
    uint8_t *s = NULL;
    uint8_t msg_fixed[MSG_LEN], msg_work[MSG_LEN], msg_tmp[MSG_LEN];
    double start, budget = opt_seconds;
    int rc = -1, w;

    if (!sig)
        return -1;
    /* The SLH-DSA "s" sets sign in about half a second or more; give
     * them three times the budget so that they get some measurements. */
    {
        size_t len = strlen(name);
        if (strncmp(name, "SLH-DSA", 7) == 0 && name[len - 1] == 's')
            budget *= 3;
    }
    pk_len = pqc_sig_public_key_size(sig);
    sk_len = pqc_sig_secret_key_size(sig);
    s_max = pqc_sig_max_signature_size(sig);
    pk = malloc(pk_len); sk_fixed = malloc(sk_len); sk_work = malloc(sk_len);
    s = malloc(s_max);
    sk_pool = calloc(KEY_POOL, sk_len);
    if (!pk || !sk_fixed || !sk_work || !s || !sk_pool)
        goto out;
    xs_bytes(msg_fixed, sizeof msg_fixed);
    if (pqc_sig_keygen(sig, pk, sk_fixed) != PQC_OK)
        goto out;
    /* Functional check. */
    if (pqc_sig_sign(sig, s, &s_len, msg_fixed, MSG_LEN, sk_fixed) != PQC_OK ||
        pqc_sig_verify(sig, msg_fixed, MSG_LEN, s, s_len, pk) != PQC_OK) {
        fprintf(stderr, "%s: signature does not verify\n", name);
        goto out;
    }
    if (by_key)
        for (k = 0; k < KEY_POOL; k++)
            if (pqc_sig_keygen(sig, pk, sk_pool + k * sk_len) != PQC_OK)
                goto out;

    start = wall_seconds();
    for (w = 0; n < MAX_MEASUREMENTS; ) {
        int b;
        if (wall_seconds() - start > budget)
            break;
        for (b = 0; b < BATCH && n < MAX_MEASUREMENTS; b++) {
            int cls = (int)(xs_next() >> 63);
            uint64_t t0, t1;
            /* The same preparation for both classes, as in kem_test(). */
            const uint8_t *key = sk_pool + (size_t)(xs_next() % KEY_POOL) * sk_len;
            /* SLH-DSA "s" signs in tenths of a second: check the budget
             * before every measurement, not only every batch. */
            if (wall_seconds() - start > budget)
                break;
            xs_bytes(msg_tmp, MSG_LEN);
            if (!by_key || cls == 0)
                key = sk_fixed;
            memcpy(sk_work, key, sk_len);
            memcpy(msg_work, (by_key || cls == 0) ? msg_fixed : msg_tmp, MSG_LEN);
            t0 = ticks();
            (void)pqc_sig_sign(sig, s, &s_len, msg_work, MSG_LEN, sk_work);
            t1 = ticks();
            if (w < WARMUP) { w++; continue; }
            m_time[n] = t1 - t0;
            m_class[n] = (uint8_t)cls;
            n++;
        }
    }
    rc = analyse(m_time, m_class, n, res);
out:
    free(pk); free(s);
    if (sk_fixed) { memset(sk_fixed, 0, sk_len); free(sk_fixed); }
    if (sk_work) { memset(sk_work, 0, sk_len); free(sk_work); }
    if (sk_pool) { memset(sk_pool, 0, sk_len * KEY_POOL); free(sk_pool); }
    pqc_sig_free(sig);
    return rc;
}

/* ------------------------------------------------------------------ */
/* Driver                                                             */
/* ------------------------------------------------------------------ */

static const char *const KEMS[] = {
    "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024",
    "HQC-128", "HQC-192", "HQC-256",
    "ML-KEM-768+X25519", "ML-KEM-1024+P256",
};

static const char *const SIGS[] = {
    "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
    "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f",
    "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-192f",
    "SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256f",
    "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192f",
    "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f",
    "ML-DSA-65+Ed25519", "ML-DSA-87+P256",
};

#define NKEMS (sizeof KEMS / sizeof KEMS[0])
#define NSIGS (sizeof SIGS / sizeof SIGS[0])
#define MAX_REPORTS (2 * (NKEMS + NSIGS))
#define MAX_ONLY 32

static const char *only[MAX_ONLY];
static int n_only = 0;
static const char *opt_tests = "decaps-ct,decaps-reject,sign-msg,sign-key";

static int selected(const char *name)
{
    int i;
    if (n_only == 0)
        return 1;
    for (i = 0; i < n_only; i++)
        if (strstr(name, only[i]))
            return 1;
    return 0;
}

static int test_enabled(const char *test)
{
    const char *p = opt_tests;
    size_t len = strlen(test);
    while ((p = strstr(p, test)) != NULL) {
        if ((p == opt_tests || p[-1] == ',') && (p[len] == ',' || p[len] == 0))
            return 1;
        p += len;
    }
    return 0;
}

static const char *verdict(const result_t *r)
{
    double t = fabs(r->max_t);
    if (r->n0 < MIN_PER_CLASS || r->n1 < MIN_PER_CLASS)
        return "too few measurements";
    if (t >= 10.0) return "**leak** (|t| >= 10)";
    if (t >= 4.5) return "possible leak (|t| >= 4.5)";
    return "no evidence";
}

static void print_row(FILE *f, const report_t *r)
{
    if (r->error) {
        fprintf(f, "| %s | %s | - | - | - | - | error |\n", r->alg, r->test);
        return;
    }
    fprintf(f, "| %s | %s | %llu / %llu | %llu / %llu | %.2f | %s | %s |\n",
            r->alg, r->test,
            (unsigned long long)r->r.n0, (unsigned long long)r->r.n1,
            (unsigned long long)r->r.med0, (unsigned long long)r->r.med1,
            r->r.max_t, r->r.crop ? "cropped" : "all",
            verdict(&r->r));
}

static void print_table(FILE *f, const report_t *rep, int n)
{
    int i;
    fprintf(f, "Timing: %s; %.0f s per test (three times that for the "
               "SLH-DSA \"s\" sets).\n\n", ticks_unit(), opt_seconds);
    fprintf(f, "| Algorithm | Test | Measurements (class 0 / 1) "
               "| Median (class 0 / 1) | max t | Subset | Result |\n");
    fprintf(f, "|---|---|---|---|---|---|---|\n");
    for (i = 0; i < n; i++)
        print_row(f, &rep[i]);
}

int main(int argc, char **argv)
{
    static report_t rep[MAX_REPORTS];
    const char *report_path = NULL;
    double fail_above = 0.0;
    int n_rep = 0, i, worst_fail = 0;
    size_t a;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--seconds") == 0 && i + 1 < argc)
            opt_seconds = atof(argv[++i]);
        else if (strcmp(argv[i], "--only") == 0 && i + 1 < argc && n_only < MAX_ONLY)
            only[n_only++] = argv[++i];
        else if (strcmp(argv[i], "--tests") == 0 && i + 1 < argc)
            opt_tests = argv[++i];
        else if (strcmp(argv[i], "--report") == 0 && i + 1 < argc)
            report_path = argv[++i];
        else if (strcmp(argv[i], "--fail-above") == 0 && i + 1 < argc)
            fail_above = atof(argv[++i]);
        else if (strcmp(argv[i], "--list") == 0) {
            for (a = 0; a < NKEMS; a++) printf("kem\t%s\n", KEMS[a]);
            for (a = 0; a < NSIGS; a++) printf("sig\t%s\n", SIGS[a]);
            return 0;
        } else {
            fprintf(stderr,
                "usage: %s [--seconds S] [--only SUBSTR]... [--tests LIST]\n"
                "          [--report FILE] [--fail-above T] [--list]\n"
                "LIST is a comma-separated subset of "
                "decaps-ct,decaps-reject,sign-msg,sign-key\n", argv[0]);
            return 2;
        }
    }
    if (opt_seconds <= 0) {
        fprintf(stderr, "--seconds must be positive\n");
        return 2;
    }
    if (pqc_init() != PQC_OK)
        return 2;
    m_time = (uint64_t *)malloc(MAX_MEASUREMENTS * sizeof *m_time);
    m_class = (uint8_t *)malloc(MAX_MEASUREMENTS);
    if (!m_time || !m_class) {
        fprintf(stderr, "out of memory\n");
        return 2;
    }

    for (a = 0; a < NKEMS; a++) {
        int reject;
        if (!selected(KEMS[a]))
            continue;
        for (reject = 0; reject < 2; reject++) {
            report_t *r = &rep[n_rep++];
            r->alg = KEMS[a];
            r->test = reject ? "decaps-reject" : "decaps-ct";
            if (!test_enabled(r->test)) { n_rep--; continue; }
            r->error = kem_test(KEMS[a], reject, &r->r) != 0;
            print_row(stdout, r);
            fflush(stdout);
        }
    }
    for (a = 0; a < NSIGS; a++) {
        int by_key;
        if (!selected(SIGS[a]))
            continue;
        for (by_key = 0; by_key < 2; by_key++) {
            report_t *r = &rep[n_rep++];
            r->alg = SIGS[a];
            r->test = by_key ? "sign-key" : "sign-msg";
            if (!test_enabled(r->test)) { n_rep--; continue; }
            r->error = sig_test(SIGS[a], by_key, &r->r) != 0;
            print_row(stdout, r);
            fflush(stdout);
        }
    }

    printf("\n");
    print_table(stdout, rep, n_rep);
    if (report_path) {
        FILE *f = fopen(report_path, "w");
        if (!f) {
            fprintf(stderr, "cannot write %s\n", report_path);
            return 2;
        }
        print_table(f, rep, n_rep);
        fclose(f);
    }
    free(m_time);
    free(m_class);

    for (i = 0; i < n_rep; i++) {
        if (rep[i].error)
            return 2;
        if (fail_above > 0 && fabs(rep[i].r.max_t) > fail_above)
            worst_fail = 1;
    }
    return worst_fail;
}
