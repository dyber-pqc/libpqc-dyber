/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * The reserve-then-sign API for stateful signatures (pqc_sig_stateful_*,
 * include/pqc/sig.h, docs/stateful-signatures.md), on LMS-SHA256-H10 and
 * XMSS-SHA2_10_256. The larger trees take too long per signature.
 *
 * The "disk" here is an in-memory struct whose persist callback can be made
 * to fail. Checked:
 *   - the callback stores a key before any signature from the range it
 *     reserves is released, and every released index is below the stored
 *     one at the time it is released;
 *   - a failing callback produces no signature, consumes no index and
 *     leaves the reservation as it was; retrying afterwards is safe;
 *   - contexts loaded again from the stored key (a crash, a restart) never
 *     reuse an index or overlap an earlier reservation;
 *   - exhaustion: reserving past the end, signing the last indices, and
 *     the errors afterwards;
 *   - argument and key checks, and pqc_sig_signatures_remaining().
 *
 * There are no published test vectors for this API: it is state handling
 * around the RFC 8554 / RFC 8391 signing code, which test_kat_stateful_hbs
 * and test_kat_lms_rfc8554 check against the RFCs. Every signature made
 * here is checked with pqc_sig_verify().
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

static uint32_t get32(const uint8_t *b)
{
    return ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) |
           ((uint32_t)b[2] << 8) | (uint32_t)b[3];
}

static void put32(uint8_t *b, uint32_t v)
{
    b[0] = (uint8_t)(v >> 24);
    b[1] = (uint8_t)(v >> 16);
    b[2] = (uint8_t)(v >> 8);
    b[3] = (uint8_t)v;
}

/* ------------------------------------------------------------------ */
/* Fake durable storage                                                 */
/* ------------------------------------------------------------------ */

enum { DISK_OK = 0, DISK_FAIL = 1, DISK_WRITE_THEN_FAIL = 2 };

typedef struct {
    const PQC_SIG *sig;
    uint8_t *key;          /* the stored secret key */
    size_t key_len;
    uint64_t max;          /* signatures per key */
    int mode;
    int calls;             /* successful or not */
    int bad_order;         /* a stored index went backwards */
    int released_above;    /* a released index was >= the old stored one */
    /* Highest index released by the test so far, + 1 (0 if none). */
    uint64_t released_end;
} disk_t;

static uint64_t key_index(const PQC_SIG *sig, const uint8_t *key, uint64_t max)
{
    uint64_t rem = 0;
    if (pqc_sig_signatures_remaining(sig, key, &rem) != PQC_OK)
        return (uint64_t)-1;
    return max - rem;
}

static int disk_persist(void *user, const uint8_t *key, size_t len)
{
    disk_t *d = (disk_t *)user;
    uint64_t old_idx, new_idx;

    d->calls++;
    if (len != d->key_len)
        return -1;
    if (d->mode == DISK_FAIL)
        return -1;

    old_idx = key_index(d->sig, d->key, d->max);
    new_idx = key_index(d->sig, key, d->max);
    /* Never move the stored index back. */
    if (new_idx == (uint64_t)-1 || new_idx < old_idx)
        d->bad_order = 1;
    /* Everything released so far is covered by the key being replaced. */
    if (d->released_end > old_idx)
        d->released_above = 1;

    memcpy(d->key, key, len);
    return d->mode == DISK_WRITE_THEN_FAIL ? -1 : 0;
}

/* ------------------------------------------------------------------ */
/* Per-algorithm test                                                   */
/* ------------------------------------------------------------------ */

typedef struct {
    const char *alg;
    size_t index_offset;   /* of the big-endian u32 index in the secret key */
} alg_t;

typedef struct {
    const alg_t *a;
    PQC_SIG *sig;
    uint8_t *pk;
    uint8_t *sigbuf;
    size_t sk_len, sig_max;
    uint64_t max;
    disk_t disk;
    /* Indices of every signature released in this run. */
    unsigned char *used;
    int reused;
} fixture_t;

static const uint8_t MSG[] = "stateful signature API test";

/*
 * Sign through ctx and check the result: it verifies, its index was not
 * used before, and it is below the stored index. Returns the index, or
 * -1 on failure (status in *rc).
 */
static long sign_one(fixture_t *f, PQC_SIG_STATEFUL *ctx, pqc_status_t *rc_out)
{
    size_t slen = 0;
    uint64_t idx, stored;
    pqc_status_t rc;

    rc = pqc_sig_stateful_sign(ctx, f->sigbuf, &slen, MSG, sizeof(MSG));
    if (rc_out) *rc_out = rc;
    if (rc != PQC_OK)
        return -1;
    if (slen < 4 || pqc_sig_verify(f->sig, MSG, sizeof(MSG), f->sigbuf,
                                   slen, f->pk) != PQC_OK) {
        check(0, "signature from the context verifies");
        return -1;
    }
    idx = get32(f->sigbuf);
    stored = key_index(f->sig, f->disk.key, f->max);
    if (idx >= stored)
        f->disk.released_above = 1;
    if (idx >= f->max || f->used[idx])
        f->reused = 1;
    else
        f->used[idx] = 1;
    if (idx + 1 > f->disk.released_end)
        f->disk.released_end = idx + 1;
    return (long)idx;
}

static PQC_SIG_STATEFUL *load(fixture_t *f, uint64_t batch)
{
    PQC_SIG_STATEFUL *ctx = NULL;
    if (pqc_sig_stateful_new(&ctx, f->a->alg, f->disk.key, f->sk_len,
                             disk_persist, &f->disk, batch) != PQC_OK)
        return NULL;
    return ctx;
}

static void test_persist_before_release(fixture_t *f)
{
    PQC_SIG_STATEFUL *ctx;
    long i0, i1, i2;
    int calls0;

    printf(" persist before release (batch 2)\n");
    ctx = load(f, 2);
    check(ctx != NULL, "context created from the stored key");
    if (!ctx) return;
    check(pqc_sig_stateful_reserved(ctx) == 0, "nothing reserved on load");
    check(pqc_sig_stateful_remaining(ctx) == f->max, "all signatures remain");

    calls0 = f->disk.calls;
    i0 = sign_one(f, ctx, NULL);
    check(i0 == 0, "first signature uses index 0");
    check(f->disk.calls == calls0 + 1, "first signature called persist once");
    check(key_index(f->sig, f->disk.key, f->max) == 2,
          "stored key's index is past the reserved range [0, 2)");
    check(pqc_sig_stateful_reserved(ctx) == 1, "one reserved signature left");

    i1 = sign_one(f, ctx, NULL);
    check(i1 == 1, "second signature uses index 1");
    check(f->disk.calls == calls0 + 1, "within the range: no persist");
    check(pqc_sig_stateful_reserved(ctx) == 0, "reservation used up");

    i2 = sign_one(f, ctx, NULL);
    check(i2 == 2, "third signature uses index 2");
    check(f->disk.calls == calls0 + 2, "new range: persisted first");
    check(key_index(f->sig, f->disk.key, f->max) == 4,
          "stored key's index is past [2, 4)");
    check(pqc_sig_stateful_remaining(ctx) == f->max - 3, "remaining = max - 3");

    check(!f->disk.released_above,
          "no released index ever reached the stored index");
    check(!f->disk.bad_order, "stored index never went backwards");
    pqc_sig_stateful_free(ctx);
}

static void test_persist_failure(fixture_t *f)
{
    PQC_SIG_STATEFUL *ctx;
    uint8_t *before = (uint8_t *)malloc(f->sk_len);
    size_t slen = 12345, i;
    uint64_t rem, stored;
    pqc_status_t rc;
    long idx;
    int sentinel_kept = 1;

    printf(" failing persist callback\n");
    if (!before) { check(0, "allocation"); return; }

    /* After the previous group the stored key is at 4: start there. */
    ctx = load(f, 3);
    check(ctx != NULL, "context created");
    if (!ctx) { free(before); return; }
    stored = key_index(f->sig, f->disk.key, f->max);
    rem = pqc_sig_stateful_remaining(ctx);
    memcpy(before, f->disk.key, f->sk_len);

    f->disk.mode = DISK_FAIL;
    memset(f->sigbuf, 0xA5, f->sig_max);
    rc = pqc_sig_stateful_sign(ctx, f->sigbuf, &slen, MSG, sizeof(MSG));
    check(rc == PQC_ERROR_STATE_PERSIST_FAILED,
          "sign returns PQC_ERROR_STATE_PERSIST_FAILED");
    check(slen == 0, "signature length is 0");
    for (i = 0; i < f->sig_max; i++)
        if (f->sigbuf[i] != 0xA5) sentinel_kept = 0;
    check(sentinel_kept, "signature buffer not written");
    check(pqc_sig_stateful_remaining(ctx) == rem, "no index consumed");
    check(pqc_sig_stateful_reserved(ctx) == 0, "nothing reserved");
    check(memcmp(before, f->disk.key, f->sk_len) == 0, "stored key unchanged");

    rc = pqc_sig_stateful_reserve(ctx, 2);
    check(rc == PQC_ERROR_STATE_PERSIST_FAILED,
          "reserve returns PQC_ERROR_STATE_PERSIST_FAILED");
    check(pqc_sig_stateful_reserved(ctx) == 0, "still nothing reserved");

    /*
     * A write that reached the disk but reported failure (e.g. the
     * directory sync failed): the context must still not use the range.
     */
    f->disk.mode = DISK_WRITE_THEN_FAIL;
    rc = pqc_sig_stateful_sign(ctx, f->sigbuf, &slen, MSG, sizeof(MSG));
    check(rc == PQC_ERROR_STATE_PERSIST_FAILED && slen == 0,
          "write-then-fail: no signature");
    check(pqc_sig_stateful_remaining(ctx) == rem &&
          pqc_sig_stateful_reserved(ctx) == 0,
          "write-then-fail: no index consumed, nothing reserved");

    /* Retry with a working disk: signs with the index that was next. */
    f->disk.mode = DISK_OK;
    idx = sign_one(f, ctx, &rc);
    check(rc == PQC_OK && idx == (long)stored,
          "retry signs with the index that was next");
    check(pqc_sig_stateful_remaining(ctx) == rem - 1, "one index consumed");
    check(!f->disk.bad_order && !f->disk.released_above && !f->reused,
          "ordering held through the failures");

    pqc_sig_stateful_free(ctx);
    free(before);
}

static void test_reload(fixture_t *f)
{
    PQC_SIG_STATEFUL *a, *b, *c;
    uint64_t stored;
    long ia, ib, ic;

    printf(" reload from storage (crash and restart)\n");

    /* Process A reserves 5 and signs once, then "crashes". */
    a = load(f, 5);
    check(a != NULL, "context A created");
    if (!a) return;
    ia = sign_one(f, a, NULL);
    stored = key_index(f->sig, f->disk.key, f->max);
    check(ia >= 0 && stored == (uint64_t)ia + 5,
          "A reserved [i, i+5) and signed with i");
    check(pqc_sig_stateful_reserved(a) == 4, "A has 4 reserved left");
    /* Leak nothing, but do not let A write anything else: it is gone. */
    pqc_sig_stateful_free(a);

    /* Process B loads the stored key. */
    b = load(f, 1);
    check(b != NULL, "context B created");
    if (!b) return;
    check(pqc_sig_stateful_reserved(b) == 0, "B starts with no reservation");
    ib = sign_one(f, b, NULL);
    check(ib == (long)stored, "B's first index is the stored index");
    check(ib > ia + 4, "B does not overlap A's reservation");
    check(key_index(f->sig, f->disk.key, f->max) == (uint64_t)ib + 1,
          "batch 1 stores exactly one past the signature");

    /* B reserves ahead explicitly, then crashes too. */
    check(pqc_sig_stateful_reserve(b, 10) == PQC_OK, "B reserves 10");
    check(pqc_sig_stateful_reserved(b) == 10, "B has 10 reserved");
    check(pqc_sig_stateful_reserve(b, 4) == PQC_OK &&
          pqc_sig_stateful_reserved(b) == 10,
          "reserving fewer than already reserved is a no-op");
    stored = key_index(f->sig, f->disk.key, f->max);
    pqc_sig_stateful_free(b);

    c = load(f, 1);
    check(c != NULL, "context C created");
    if (!c) return;
    ic = sign_one(f, c, NULL);
    check(ic == (long)stored && ic > ib + 10,
          "C starts after B's explicit reservation");
    pqc_sig_stateful_free(c);

    check(!f->reused, "no index used twice across reloads");
    check(!f->disk.bad_order && !f->disk.released_above,
          "stored index stayed ahead of every released signature");
}

static void test_exhaustion(fixture_t *f, const uint8_t *fresh_sk)
{
    PQC_SIG_STATEFUL *ctx;
    uint8_t *sk = (uint8_t *)malloc(f->sk_len);
    uint8_t *sig2 = (uint8_t *)malloc(f->sig_max);
    size_t slen = 0;
    uint64_t rem = 99;
    pqc_status_t rc;
    long i1;
    int calls;

    printf(" exhaustion\n");
    if (!sk || !sig2) { check(0, "allocation"); free(sk); free(sig2); return; }

    /*
     * A key with one signature left (moving the index forward is safe).
     * One signature keeps the test short: each one rebuilds the tree.
     */
    memcpy(sk, fresh_sk, f->sk_len);
    put32(sk + f->a->index_offset, (uint32_t)(f->max - 1));
    memcpy(f->disk.key, sk, f->sk_len);

    ctx = load(f, 5);
    check(ctx != NULL, "context with 1 signature left");
    if (!ctx) { free(sk); free(sig2); return; }
    check(pqc_sig_stateful_remaining(ctx) == 1, "remaining = 1");

    calls = f->disk.calls;
    check(pqc_sig_stateful_reserve(ctx, 2) == PQC_ERROR_STATE_EXHAUSTED,
          "reserving 2 of 1 is PQC_ERROR_STATE_EXHAUSTED");
    check(f->disk.calls == calls && pqc_sig_stateful_reserved(ctx) == 0,
          "and stores nothing");

    i1 = sign_one(f, ctx, NULL);
    check(i1 == (long)(f->max - 1), "signs with the last index");
    check(f->disk.calls == calls + 1 &&
          key_index(f->sig, f->disk.key, f->max) == f->max,
          "batch 5 clamped to 1: stored index is max");
    check(pqc_sig_stateful_remaining(ctx) == 0, "remaining = 0");

    calls = f->disk.calls;
    rc = pqc_sig_stateful_sign(ctx, f->sigbuf, &slen, MSG, sizeof(MSG));
    check(rc == PQC_ERROR_STATE_EXHAUSTED && slen == 0,
          "next sign is PQC_ERROR_STATE_EXHAUSTED");
    check(f->disk.calls == calls, "without calling persist");
    check(pqc_sig_stateful_reserve(ctx, 1) == PQC_ERROR_STATE_EXHAUSTED,
          "reserve(1) is PQC_ERROR_STATE_EXHAUSTED");
    pqc_sig_stateful_free(ctx);

    /* The stored key is exhausted for every API. */
    check(pqc_sig_signatures_remaining(f->sig, f->disk.key, &rem) == PQC_OK &&
          rem == 0, "stored key: pqc_sig_signatures_remaining = 0");
    memcpy(sk, f->disk.key, f->sk_len);
    rc = pqc_sig_sign_stateful(f->sig, sig2, &slen, MSG, sizeof(MSG), sk);
    check(rc == PQC_ERROR_STATE_EXHAUSTED,
          "low-level pqc_sig_sign_stateful refuses the stored key");
    ctx = load(f, 1);
    check(ctx != NULL && pqc_sig_stateful_remaining(ctx) == 0,
          "an exhausted key loads, with 0 remaining");
    if (ctx) {
        rc = pqc_sig_stateful_sign(ctx, f->sigbuf, &slen, MSG, sizeof(MSG));
        check(rc == PQC_ERROR_STATE_EXHAUSTED, "and cannot sign");
        pqc_sig_stateful_free(ctx);
    }
    check(!f->reused && !f->disk.released_above, "no index reused");

    free(sk);
    free(sig2);
}

static void test_arguments(fixture_t *f, const uint8_t *fresh_sk)
{
    PQC_SIG_STATEFUL *ctx = NULL;
    uint8_t *sk = (uint8_t *)malloc(f->sk_len);
    uint64_t rem = 0;
    pqc_status_t rc;

    printf(" arguments and key checks\n");
    if (!sk) { check(0, "allocation"); return; }

    check(pqc_sig_signatures_remaining(f->sig, fresh_sk, &rem) == PQC_OK &&
          rem == f->max, "fresh key: all signatures remain");

    ctx = (PQC_SIG_STATEFUL *)(void *)sk;   /* any non-NULL value */
    rc = pqc_sig_stateful_new(&ctx, f->a->alg, fresh_sk, f->sk_len,
                              disk_persist, &f->disk, 0);
    check(rc == PQC_ERROR_INVALID_ARGUMENT && ctx == NULL,
          "reserve_batch 0 rejected, *ctx set to NULL");
    rc = pqc_sig_stateful_new(&ctx, f->a->alg, fresh_sk, f->sk_len,
                              NULL, &f->disk, 1);
    check(rc == PQC_ERROR_INVALID_ARGUMENT, "NULL persist rejected");
    rc = pqc_sig_stateful_new(&ctx, f->a->alg, fresh_sk, f->sk_len - 1,
                              disk_persist, &f->disk, 1);
    check(rc == PQC_ERROR_INVALID_ARGUMENT, "wrong key length rejected");
    rc = pqc_sig_stateful_new(&ctx, "no-such-algorithm", fresh_sk, f->sk_len,
                              disk_persist, &f->disk, 1);
    check(rc == PQC_ERROR_NOT_SUPPORTED, "unknown algorithm rejected");
    if (pqc_sig_is_enabled(PQC_SIG_ML_DSA_44)) {
        rc = pqc_sig_stateful_new(&ctx, PQC_SIG_ML_DSA_44, fresh_sk,
                                  f->sk_len, disk_persist, &f->disk, 1);
        check(rc == PQC_ERROR_NOT_SUPPORTED, "stateless algorithm rejected");
    }

    /* Index past the end. */
    memcpy(sk, fresh_sk, f->sk_len);
    put32(sk + f->a->index_offset, (uint32_t)(f->max + 1));
    rc = pqc_sig_stateful_new(&ctx, f->a->alg, sk, f->sk_len,
                              disk_persist, &f->disk, 1);
    check(rc == PQC_ERROR_INVALID_KEY, "index > max rejected");
    check(pqc_sig_signatures_remaining(f->sig, sk, &rem) ==
          PQC_ERROR_INVALID_KEY, "remaining query rejects it too");

    /* A key for another parameter set (typecode / OID byte changed). */
    memcpy(sk, fresh_sk, f->sk_len);
    if (f->a->index_offset == 48)       /* LMS: LMS typecode at 52 */
        put32(sk + 52, get32(sk + 52) + 1);
    else                                /* XMSS: OID at 136 */
        put32(sk + 136, get32(sk + 136) + 1);
    rc = pqc_sig_stateful_new(&ctx, f->a->alg, sk, f->sk_len,
                              disk_persist, &f->disk, 1);
    check(rc == PQC_ERROR_INVALID_KEY, "key of another parameter set rejected");

    check(pqc_sig_stateful_reserve(NULL, 1) == PQC_ERROR_INVALID_ARGUMENT,
          "reserve(NULL) rejected");
    check(pqc_sig_stateful_remaining(NULL) == 0 &&
          pqc_sig_stateful_reserved(NULL) == 0 &&
          pqc_sig_stateful_sig(NULL) == NULL, "NULL queries return 0/NULL");
    pqc_sig_stateful_free(NULL);

    ctx = load(f, 1);
    if (ctx) {
        size_t slen = 0;
        check(pqc_sig_stateful_reserve(ctx, 0) == PQC_ERROR_INVALID_ARGUMENT,
              "reserve(0) rejected");
        check(pqc_sig_stateful_sign(ctx, NULL, &slen, MSG, sizeof(MSG)) ==
              PQC_ERROR_INVALID_ARGUMENT, "NULL signature buffer rejected");
        check(pqc_sig_stateful_sig(ctx) != NULL &&
              strcmp(pqc_sig_algorithm(pqc_sig_stateful_sig(ctx)),
                     f->a->alg) == 0, "pqc_sig_stateful_sig names the algorithm");
        pqc_sig_stateful_free(ctx);
    }
    free(sk);
}

static void run_alg(const alg_t *a)
{
    fixture_t f;
    uint8_t *fresh_sk = NULL;
    size_t pk_len;

    printf("%s\n", a->alg);
    if (!pqc_sig_is_enabled(a->alg)) {
        printf("  SKIP: not in this build\n");
        return;
    }
    memset(&f, 0, sizeof(f));
    f.a = a;
    f.sig = pqc_sig_new(a->alg);
    if (!f.sig) { check(0, "pqc_sig_new"); return; }
    pk_len = pqc_sig_public_key_size(f.sig);
    f.sk_len = pqc_sig_secret_key_size(f.sig);
    f.sig_max = pqc_sig_max_signature_size(f.sig);
    f.pk = (uint8_t *)malloc(pk_len);
    f.sigbuf = (uint8_t *)malloc(f.sig_max);
    fresh_sk = (uint8_t *)malloc(f.sk_len);
    f.disk.key = (uint8_t *)malloc(f.sk_len);
    if (!f.pk || !f.sigbuf || !fresh_sk || !f.disk.key) {
        check(0, "allocation");
        goto out;
    }
    if (pqc_sig_keygen(f.sig, f.pk, fresh_sk) != PQC_OK) {
        check(0, "keygen");
        goto out;
    }
    if (pqc_sig_signatures_remaining(f.sig, fresh_sk, &f.max) != PQC_OK ||
        f.max != 1024) {
        check(0, "fresh key has 1024 signatures");
        goto out;
    }
    f.used = (unsigned char *)calloc((size_t)f.max, 1);
    if (!f.used) { check(0, "allocation"); goto out; }
    f.disk.sig = f.sig;
    f.disk.key_len = f.sk_len;
    f.disk.max = f.max;
    /* The application stores the key from keygen before using it. */
    memcpy(f.disk.key, fresh_sk, f.sk_len);

    test_arguments(&f, fresh_sk);
    test_persist_before_release(&f);
    test_persist_failure(&f);
    test_reload(&f);
    test_exhaustion(&f, fresh_sk);

out:
    free(f.used);
    free(f.pk);
    free(f.sigbuf);
    if (fresh_sk) pqc_memzero(fresh_sk, f.sk_len);
    free(fresh_sk);
    if (f.disk.key) pqc_memzero(f.disk.key, f.sk_len);
    free(f.disk.key);
    pqc_sig_free(f.sig);
}

int main(void)
{
    static const alg_t algs[] = {
        {PQC_SIG_LMS_SHA256_H10, 48},   /* q at sk[48..51] (lms.c) */
        {PQC_SIG_XMSS_SHA2_10_256, 0},  /* idx at sk[0..3] (xmss.c) */
    };
    size_t i;
    int ran = 0;

    if (pqc_init() != PQC_OK) {
        printf("pqc_init failed\n");
        return 1;
    }
    check(strcmp(pqc_status_string(PQC_ERROR_STATE_PERSIST_FAILED),
                 "unknown error") != 0,
          "PQC_ERROR_STATE_PERSIST_FAILED has a status string");
    for (i = 0; i < sizeof(algs) / sizeof(algs[0]); i++) {
        ran += pqc_sig_is_enabled(algs[i].alg);
        run_alg(&algs[i]);
    }
    if (!ran) {
        printf("SKIP: neither LMS nor XMSS in this build\n");
        return 77;
    }
    printf("\n%s (%d failure%s)\n", failures ? "FAILED" : "OK", failures,
           failures == 1 ? "" : "s");
    return failures ? 1 : 0;
}
