/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * MAYO known-answer test against the official MAYO-C round-2 KATs.
 *
 * For each parameter set this regenerates the complete response file --
 * 100 vectors of seed, mlen, msg, pk, sk, smlen, sm from NIST's AES-256
 * CTR DRBG, as the reference's apps/PQCgenKAT_sign.c does (sm is the
 * signature followed by the message) -- and compares its SHA-256 with
 * that of the official file:
 *
 *   KAT/PQCsignKAT_24_MAYO_1.rsp   (MAYO-1)
 *   KAT/PQCsignKAT_24_MAYO_2.rsp   (MAYO-2)
 *   KAT/PQCsignKAT_32_MAYO_3.rsp   (MAYO-3)
 *   KAT/PQCsignKAT_40_MAYO_5.rsp   (MAYO-5)
 *
 * from https://github.com/PQCMayo/MAYO-C, tag round2 (commit
 * 11ff0f04eb58; archive SHA-256
 * 2aef85a56396ba3d431ca978980316c63edf10317dd9bde1a3cd42f1106a083a).
 * Only the hashes are kept here. It also verifies every vector's
 * signature through the library API, and checks that the same signature
 * is rejected with one bit changed in s and in the salt, and with the
 * message changed.
 *
 *   test_kat_mayo [LEVEL] [OUTDIR]
 *
 * LEVEL (1, 2, 3 or 5) limits the run to one parameter set; OUTDIR
 * writes the regenerated files there, to diff against the official ones.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pqc/pqc.h"
#include "core/common/hash/sha2.h"
#include "nist_drbg.h"

#define KAT_COUNT 100

static nist_drbg_t drbg;

static pqc_status_t kat_rng(uint8_t *buf, size_t len, void *ctx)
{
    (void)ctx;
    nist_drbg_randombytes(&drbg, buf, len);
    return PQC_OK;
}

typedef struct {
    char *p;
    size_t len, cap;
} sbuf_t;

static void put(sbuf_t *b, const char *s, size_t n)
{
    if (b->len + n + 1 > b->cap) {
        b->cap = (b->len + n + 1) * 2;
        b->p = (char *)realloc(b->p, b->cap);
        if (!b->p) { fprintf(stderr, "out of memory\n"); exit(2); }
    }
    memcpy(b->p + b->len, s, n);
    b->len += n;
}

static void puts_(sbuf_t *b, const char *s) { put(b, s, strlen(s)); }

static void put_hex(sbuf_t *b, const char *label, const uint8_t *v, size_t n)
{
    static const char hx[] = "0123456789ABCDEF";
    size_t i;
    char two[2];
    puts_(b, label);
    puts_(b, " = ");
    for (i = 0; i < n; i++) {
        two[0] = hx[v[i] >> 4];
        two[1] = hx[v[i] & 15];
        put(b, two, 2);
    }
    if (n == 0)
        puts_(b, "00");
    puts_(b, "\n");
}

static void *xmalloc(size_t n)
{
    void *p = malloc(n ? n : 1);
    if (!p) { fprintf(stderr, "out of memory\n"); exit(2); }
    return p;
}

static int run_level(int level, const char *alg, const char *rsp,
                     const char *expect_hex, const char *outdir)
{
    PQC_SIG *sig = pqc_sig_new(alg);
    uint8_t entropy[48], seeds[KAT_COUNT][48], digest[32];
    uint8_t *msgs[KAT_COUNT], *pk, *sk, *sm;
    size_t mlens[KAT_COUNT], pkl, skl, sigl, siglen;
    sbuf_t out = {0};
    char line[96], got_hex[65];
    int i, bad_verify = 0, bad_reject = 0;

    if (!sig) {
        printf("  SKIP  %s (not in this build)\n", alg);
        return 0;
    }
    pkl = pqc_sig_public_key_size(sig);
    skl = pqc_sig_secret_key_size(sig);
    sigl = pqc_sig_max_signature_size(sig);
    pk = xmalloc(pkl);
    sk = xmalloc(skl);
    sm = xmalloc(sigl + 33 * KAT_COUNT);

    /*
     * Master DRBG on 0..47; for each count a 48-byte seed and then a
     * message of 33 * (count + 1) bytes (PQCgenKAT_sign).
     */
    for (i = 0; i < 48; i++) entropy[i] = (uint8_t)i;
    nist_drbg_init(&drbg, entropy);
    for (i = 0; i < KAT_COUNT; i++) {
        nist_drbg_randombytes(&drbg, seeds[i], 48);
        mlens[i] = (size_t)33 * (size_t)(i + 1);
        msgs[i] = xmalloc(mlens[i]);
        nist_drbg_randombytes(&drbg, msgs[i], mlens[i]);
    }

    snprintf(line, sizeof line, "# MAYO_%d\n\n", level);
    puts_(&out, line);
    pqc_set_rng(kat_rng, NULL);
    for (i = 0; i < KAT_COUNT; i++) {
        snprintf(line, sizeof line, "count = %d\n", i);
        puts_(&out, line);
        put_hex(&out, "seed", seeds[i], 48);
        snprintf(line, sizeof line, "mlen = %u\n", (unsigned)mlens[i]);
        puts_(&out, line);
        put_hex(&out, "msg", msgs[i], mlens[i]);

        nist_drbg_init(&drbg, seeds[i]);
        siglen = 0;
        if (pqc_sig_keygen(sig, pk, sk) != PQC_OK ||
            pqc_sig_sign(sig, sm, &siglen, msgs[i], mlens[i], sk) != PQC_OK ||
            siglen != sigl) {
            printf("  FAIL  %s count %d: keygen/sign error\n", alg, i);
            pqc_set_rng(NULL, NULL);
            return 1;
        }
        memcpy(sm + siglen, msgs[i], mlens[i]);
        put_hex(&out, "pk", pk, pkl);
        put_hex(&out, "sk", sk, skl);
        snprintf(line, sizeof line, "smlen = %u\n",
                 (unsigned)(siglen + mlens[i]));
        puts_(&out, line);
        put_hex(&out, "sm", sm, siglen + mlens[i]);
        puts_(&out, "\n");

        if (pqc_sig_verify(sig, msgs[i], mlens[i], sm, siglen, pk) != PQC_OK)
            bad_verify++;
        /* One bit of s, one bit of the salt, and the message. */
        sm[0] ^= 0x10;
        bad_reject += pqc_sig_verify(sig, msgs[i], mlens[i], sm, siglen, pk) == PQC_OK;
        sm[0] ^= 0x10;
        sm[siglen - 1] ^= 0x01;
        bad_reject += pqc_sig_verify(sig, msgs[i], mlens[i], sm, siglen, pk) == PQC_OK;
        sm[siglen - 1] ^= 0x01;
        msgs[i][0] ^= 0x01;
        bad_reject += pqc_sig_verify(sig, msgs[i], mlens[i], sm, siglen, pk) == PQC_OK;
        msgs[i][0] ^= 0x01;
    }
    pqc_set_rng(NULL, NULL);

    pqc_sha256(digest, (const uint8_t *)out.p, out.len);
    for (i = 0; i < 32; i++)
        snprintf(got_hex + 2 * i, 3, "%02x", digest[i]);

    if (outdir) {
        char path[512];
        FILE *f;
        snprintf(path, sizeof path, "%s/%s", outdir, rsp);
        f = fopen(path, "wb");
        if (f) { fwrite(out.p, 1, out.len, f); fclose(f); }
    }

    printf("  %s  %s: regenerated %s, sha256 %s\n",
           strcmp(got_hex, expect_hex) == 0 ? "PASS" : "FAIL", alg, rsp,
           got_hex);
    printf("  %s  %s: %d/%d signatures verify\n",
           bad_verify ? "FAIL" : "PASS", alg, KAT_COUNT - bad_verify, KAT_COUNT);
    printf("  %s  %s: modified signatures and messages rejected "
           "(%d accepted)\n", bad_reject ? "FAIL" : "PASS", alg, bad_reject);

    for (i = 0; i < KAT_COUNT; i++)
        free(msgs[i]);
    free(out.p); free(pk); free(sk); free(sm);
    pqc_sig_free(sig);
    return (strcmp(got_hex, expect_hex) != 0) + (bad_verify != 0) +
           (bad_reject != 0);
}

int main(int argc, char **argv)
{
    static const struct {
        int level;
        const char *alg;
        const char *rsp;
        const char *sha256;
    } L[] = {
        { 1, "MAYO-1", "PQCsignKAT_24_MAYO_1.rsp",
          "4e56d600d7c0027952dd40725cb9ff05c0b5b10550dcdd72b17ce904f70e86de" },
        { 2, "MAYO-2", "PQCsignKAT_24_MAYO_2.rsp",
          "a68435c4f30e4b0ed64ce8c82eb1d732fbad91399accf3416409542e57bdc966" },
        { 3, "MAYO-3", "PQCsignKAT_32_MAYO_3.rsp",
          "6727eb49619fd83f22882b767622e2328e1f6b45fc34fcf320d9a5105a70f06d" },
        { 5, "MAYO-5", "PQCsignKAT_40_MAYO_5.rsp",
          "828e5c3e0632f03a2a3d25fe552a29b0a1372b7e7327d4a56ed0bb24696930ac" },
    };
    int only = argc > 1 ? atoi(argv[1]) : 0, failures = 0;
    const char *outdir = argc > 2 ? argv[2] : NULL;
    size_t i;

    printf("MAYO known-answer tests (official MAYO-C round2 KATs)\n");
    if (pqc_init() != PQC_OK) return 2;
    if (nist_aes256_selftest() != 0) {
        printf("  FAIL  AES-256 does not match FIPS 197 C.3\n");
        return 1;
    }
    printf("  PASS  AES-256 (FIPS 197 C.3) for the NIST DRBG\n");
    for (i = 0; i < sizeof L / sizeof L[0]; i++)
        if (!only || only == L[i].level)
            failures += run_level(L[i].level, L[i].alg, L[i].rsp, L[i].sha256,
                                  outdir);
    printf("%d failure(s)\n", failures);
    return failures ? 1 : 0;
}
