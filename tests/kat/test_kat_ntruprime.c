/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Streamlined NTRU Prime known-answer test against the official NIST
 * round-3 KATs.
 *
 * For each parameter set this regenerates the complete response file --
 * 100 vectors of seed, pk, sk, ct, ss from NIST's AES-256 CTR DRBG, as
 * the reference's nist/kat_kem.c does -- and compares its SHA-256 with
 * that of the official file:
 *
 *   KAT/kem/sntrup761/kat_kem.rsp
 *   KAT/kem/sntrup857/kat_kem.rsp
 *   KAT/kem/sntrup953/kat_kem.rsp
 *   KAT/kem/sntrup1013/kat_kem.rsp
 *   KAT/kem/sntrup1277/kat_kem.rsp
 *
 * from the NTRU Prime team's round-3 submission package,
 * https://ntruprime.cr.yp.to/nist/ntruprime-20201007.tar.gz (SHA-256
 * 280e5dad090144446a49cc0e283163b8167a7961f5ccb183817501fcc3b695ce).
 * Only the hashes are kept here. It also decapsulates every vector and
 * checks implicit rejection against an independent computation.
 *
 *   test_kat_ntruprime [P] [OUTDIR]
 *
 * P (761, 857, 953, 1013 or 1277) limits the run to one parameter set;
 * OUTDIR writes the regenerated files there, to diff against the
 * official ones.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pqc/pqc.h"
#include "core/common/hash/sha2.h"
#include "nist_drbg.h"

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
    puts_(b, "\n");
}

/* Hash_b(s): the first 32 bytes of SHA-512(b || s). */
static void hash_prefix(uint8_t out[32], uint8_t b, const uint8_t *s, size_t n)
{
    uint8_t h[64];
    pqc_sha512_ctx c;
    pqc_sha512_init(&c);
    pqc_sha512_update(&c, &b, 1);
    pqc_sha512_update(&c, s, n);
    pqc_sha512_final(&c, h);
    memcpy(out, h, 32);
}

/*
 * The implicit-rejection secret, computed from the specification rather
 * than the implementation. The secret key is
 *   f || 1/g || pk || rho || Hash4(pk),
 * with f, 1/g and rho each Small_bytes = ceil(p/4) bytes, and a
 * ciphertext that fails re-encryption gives
 *   K_bar = Hash0(Hash3(rho) || ct).
 */
static void rejection_secret(uint8_t out[32], const uint8_t *sk, size_t pkl,
                             const uint8_t *ct, size_t ctl, int p)
{
    size_t small = ((size_t)p + 3) / 4;
    uint8_t *buf = malloc(32 + ctl);
    if (!buf) { fprintf(stderr, "out of memory\n"); exit(2); }
    hash_prefix(buf, 3, sk + 2 * small + pkl, small);
    memcpy(buf + 32, ct, ctl);
    hash_prefix(out, 0, buf, 32 + ctl);
    free(buf);
}

static int run_set(int p, const char *alg, const char *expect_hex,
                   const char *outdir)
{
    PQC_KEM *kem = pqc_kem_new(alg);
    uint8_t entropy[48], seeds[100][48], digest[32], *pk, *sk, *ct, *ss, *ss2;
    size_t pkl, skl, ctl, ssl;
    sbuf_t out = {0};
    char line[64], got_hex[65];
    int i, bad_decaps = 0;

    if (!kem) {
        printf("  SKIP  %s (not in this build)\n", alg);
        return 0;
    }
    pkl = pqc_kem_public_key_size(kem);
    skl = pqc_kem_secret_key_size(kem);
    ctl = pqc_kem_ciphertext_size(kem);
    ssl = pqc_kem_shared_secret_size(kem);
    pk = malloc(pkl); sk = malloc(skl); ct = malloc(ctl);
    ss = malloc(ssl); ss2 = malloc(ssl);
    if (!pk || !sk || !ct || !ss || !ss2) return 1;

    /* Master DRBG on 0..47, one 48-byte seed per count (PQCgenKAT_kem). */
    for (i = 0; i < 48; i++) entropy[i] = (uint8_t)i;
    nist_drbg_init(&drbg, entropy);
    for (i = 0; i < 100; i++)
        nist_drbg_randombytes(&drbg, seeds[i], 48);

    snprintf(line, sizeof line, "# kem/%s\n\n", alg);
    puts_(&out, line);
    pqc_set_rng(kat_rng, NULL);
    for (i = 0; i < 100; i++) {
        snprintf(line, sizeof line, "count = %d\n", i);
        puts_(&out, line);
        put_hex(&out, "seed", seeds[i], 48);
        nist_drbg_init(&drbg, seeds[i]);
        if (pqc_kem_keygen(kem, pk, sk) != PQC_OK ||
            pqc_kem_encaps(kem, ct, ss, pk) != PQC_OK) {
            printf("  FAIL  %s count %d: keygen/encaps error\n", alg, i);
            pqc_set_rng(NULL, NULL);
            return 1;
        }
        put_hex(&out, "pk", pk, pkl);
        put_hex(&out, "sk", sk, skl);
        put_hex(&out, "ct", ct, ctl);
        put_hex(&out, "ss", ss, ssl);
        puts_(&out, "\n");
        if (pqc_kem_decaps(kem, ss2, ct, sk) != PQC_OK ||
            memcmp(ss, ss2, ssl) != 0)
            bad_decaps++;
    }
    pqc_set_rng(NULL, NULL);

    pqc_sha256(digest, (const uint8_t *)out.p, out.len);
    for (i = 0; i < 32; i++)
        snprintf(got_hex + 2 * i, 3, "%02x", digest[i]);

    if (outdir) {
        char path[512];
        FILE *f;
        snprintf(path, sizeof path, "%s/%s-kat_kem.rsp", outdir, alg);
        f = fopen(path, "wb");
        if (f) { fwrite(out.p, 1, out.len, f); fclose(f); }
    }

    printf("  %s  %s: regenerated KAT/kem/%s/kat_kem.rsp, sha256 %s\n",
           strcmp(got_hex, expect_hex) == 0 ? "PASS" : "FAIL", alg, alg,
           got_hex);
    printf("  %s  %s: 100/100 vectors decapsulate to the encapsulated secret\n",
           bad_decaps ? "FAIL" : "PASS", alg);
    if (bad_decaps)
        printf("        (%d failed)\n", bad_decaps);

    /*
     * Implicit rejection, which the KATs do not exercise: a modified
     * ciphertext must decapsulate to K_bar (see rejection_secret), in the
     * rounded polynomial and in the confirmation hash. Uses the last
     * vector's keys.
     */
    {
        static const char *part[2] = { "the rounded polynomial", "the confirmation hash" };
        size_t at[2];
        int j;
        at[0] = 10;             /* inside Rounded_encode(c) */
        at[1] = ctl - 5;        /* inside the 32-byte confirmation */
        for (j = 0; j < 2; j++) {
            uint8_t expect[32];
            int ok;
            ct[at[j]] ^= 0x01;
            rejection_secret(expect, sk, pkl, ct, ctl, p);
            ok = pqc_kem_decaps(kem, ss2, ct, sk) == PQC_OK &&
                 memcmp(ss2, expect, 32) == 0 && memcmp(ss2, ss, 32) != 0;
            ct[at[j]] ^= 0x01;
            printf("  %s  %s: ciphertext modified in %s gives K_bar\n",
                   ok ? "PASS" : "FAIL", alg, part[j]);
            bad_decaps += !ok;
        }
    }

    free(out.p); free(pk); free(sk); free(ct); free(ss); free(ss2);
    pqc_kem_free(kem);
    return (strcmp(got_hex, expect_hex) != 0) + (bad_decaps != 0);
}

int main(int argc, char **argv)
{
    /* SHA-256 of the official KAT/kem/sntrupP/kat_kem.rsp files. */
    static const struct {
        int p;
        const char *alg;
        const char *sha256;
    } L[] = {
        { 761, "sntrup761",
          "e720b256c12c50fa4281708342aae2c6a47b01ae83b152f3fd03d7680e376172" },
        { 857, "sntrup857",
          "ca8d4c876bbb2c3b105fa997f6ee0a5a839363e8c697ced2175ea9348f71c4b3" },
        { 953, "sntrup953",
          "d95e16d37e97d40496b9f2e5c67b002252254485522ac180e27d92ab8627f3d3" },
        { 1013, "sntrup1013",
          "8e282b2fdb83a95d01c6a4336875b3e303eec31d40c61437c05db8185d08d98b" },
        { 1277, "sntrup1277",
          "9e208aabc5c340932ef547abe0b14e16cf75eb7bebaafe2c3469c8d7d8b688f0" },
    };
    int only = argc > 1 ? atoi(argv[1]) : 0, failures = 0;
    const char *outdir = argc > 2 ? argv[2] : NULL;
    size_t i;

    printf("Streamlined NTRU Prime known-answer tests (official NIST round-3 KATs)\n");
    if (pqc_init() != PQC_OK) return 2;
    if (nist_aes256_selftest() != 0) {
        printf("  FAIL  AES-256 does not match FIPS 197 C.3\n");
        return 1;
    }
    printf("  PASS  AES-256 (FIPS 197 C.3) for the NIST DRBG\n");
    for (i = 0; i < sizeof L / sizeof L[0]; i++)
        if (!only || only == L[i].p)
            failures += run_set(L[i].p, L[i].alg, L[i].sha256, outdir);
    printf("%d failure(s)\n", failures);
    return failures ? 1 : 0;
}
