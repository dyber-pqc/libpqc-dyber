/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Classic McEliece known-answer test against the official round-4 KATs.
 *
 * For each parameter set this regenerates the complete response file --
 * all 10 vectors of seed, pk, sk, ct, ss from NIST's AES-256 CTR DRBG, as
 * the reference's nist/kat_kem.c does (KATNUM is 10 for every set) -- and
 * compares its SHA-256 with that of the official file:
 *
 *   KAT/kem/mceliece348864/kat_kem.rsp    (Classic-McEliece-348864)
 *   KAT/kem/mceliece460896/kat_kem.rsp    (Classic-McEliece-460896)
 *   KAT/kem/mceliece6688128/kat_kem.rsp   (Classic-McEliece-6688128)
 *   KAT/kem/mceliece6960119/kat_kem.rsp   (Classic-McEliece-6960119)
 *   KAT/kem/mceliece8192128/kat_kem.rsp   (Classic-McEliece-8192128)
 *
 * from https://classic.mceliece.org/nist/mceliece-kat-20221023.tar.gz
 * (the KATs accompanying the round-4 submission package; SHA-256
 * e63963668d05b78c37bf33994579a12e5792ca086d8d7f2a65df1abc3739dbc3).
 * Only the hashes are kept here. The official files hold 10 vectors, not
 * 100, so the whole file is reproduced rather than a prefix.
 *
 * It also decapsulates every vector, checks implicit rejection for
 * modified ciphertexts against K = SHAKE256(0 || s || C) computed from
 * the specification, and, for mceliece6960119, that a public key or
 * ciphertext with a nonzero padding bit is refused.
 *
 *   test_kat_mceliece [SET] [OUTDIR]
 *
 * SET (e.g. 348864) limits the run to one parameter set; OUTDIR writes the
 * regenerated files there, to diff against the official ones.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "pqc/pqc.h"
#include "core/common/hash/sha2.h"
#include "core/common/hash/sha3.h"
#include "nist_drbg.h"

#define KATNUM 10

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

/*
 * The implicit-rejection secret from the specification rather than the
 * implementation: K = SHAKE256(0 || s || C, 32), where s is the last n/8
 * bytes of the secret key.
 */
static void rejection_secret(uint8_t out[32], const uint8_t *sk, size_t skl,
                             size_t nbytes, const uint8_t *ct, size_t ctl)
{
    uint8_t *buf = malloc(1 + nbytes + ctl);
    if (!buf) { fprintf(stderr, "out of memory\n"); exit(2); }
    buf[0] = 0;
    memcpy(buf + 1, sk + skl - nbytes, nbytes);
    memcpy(buf + 1 + nbytes, ct, ctl);
    pqc_shake256(out, 32, buf, 1 + nbytes + ctl);
    free(buf);
}

typedef struct {
    const char *set;      /* e.g. "348864" */
    const char *alg;
    size_t n;             /* code length */
    size_t mt;            /* m * t: syndrome bits, public-key rows */
    const char *sha256;   /* of the official kat_kem.rsp */
} mce_set_t;

static int run_set(const mce_set_t *P, const char *outdir)
{
    PQC_KEM *kem = pqc_kem_new(P->alg);
    uint8_t entropy[48], seeds[KATNUM][48], digest[32];
    uint8_t *pk, *sk, *ct, *ss, *ss2;
    size_t pkl, skl, ctl, ssl;
    sbuf_t out = {0};
    char line[64], got_hex[65];
    int i, bad = 0;
    clock_t t0 = clock();

    if (!kem) {
        printf("  SKIP  %s (not in this build)\n", P->alg);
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
    for (i = 0; i < KATNUM; i++)
        nist_drbg_randombytes(&drbg, seeds[i], 48);

    snprintf(line, sizeof line, "# kem/mceliece%s\n\n", P->set);
    puts_(&out, line);
    pqc_set_rng(kat_rng, NULL);
    for (i = 0; i < KATNUM; i++) {
        snprintf(line, sizeof line, "count = %d\n", i);
        puts_(&out, line);
        put_hex(&out, "seed", seeds[i], 48);
        nist_drbg_init(&drbg, seeds[i]);
        if (pqc_kem_keygen(kem, pk, sk) != PQC_OK ||
            pqc_kem_encaps(kem, ct, ss, pk) != PQC_OK) {
            printf("  FAIL  %s count %d: keygen/encaps error\n", P->alg, i);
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
            bad++;
    }
    pqc_set_rng(NULL, NULL);

    pqc_sha256(digest, (const uint8_t *)out.p, out.len);
    for (i = 0; i < 32; i++)
        snprintf(got_hex + 2 * i, 3, "%02x", digest[i]);

    if (outdir) {
        char path[512];
        FILE *f;
        snprintf(path, sizeof path, "%s/mceliece%s-kat_kem.rsp", outdir, P->set);
        f = fopen(path, "wb");
        if (f) { fwrite(out.p, 1, out.len, f); fclose(f); }
    }

    printf("  %s  %s: regenerated mceliece%s/kat_kem.rsp, sha256 %s\n",
           strcmp(got_hex, P->sha256) == 0 ? "PASS" : "FAIL", P->alg, P->set,
           got_hex);
    printf("  %s  %s: %d/%d vectors decapsulate to the encapsulated secret\n",
           bad ? "FAIL" : "PASS", P->alg, KATNUM - bad, KATNUM);

    /*
     * Implicit rejection, which the KATs do not exercise: a ciphertext with
     * one syndrome bit flipped no longer decodes to a weight-t error, so it
     * must decapsulate to K = SHAKE256(0 || s || C). Uses the last vector.
     */
    {
        size_t at[3];
        int j, fails = 0;
        at[0] = 0;
        at[1] = ctl / 2;
        at[2] = ctl - 2;
        for (j = 0; j < 3; j++) {
            uint8_t expect[32];
            ct[at[j]] ^= 0x01;
            rejection_secret(expect, sk, skl, P->n / 8, ct, ctl);
            if (pqc_kem_decaps(kem, ss2, ct, sk) != PQC_OK ||
                memcmp(ss2, expect, 32) != 0 || memcmp(ss2, ss, 32) == 0)
                fails++;
            ct[at[j]] ^= 0x01;
        }
        printf("  %s  %s: modified ciphertexts give SHAKE256(0 || s || C)\n",
               fails ? "FAIL" : "PASS", P->alg);
        bad += fails;
    }

    /*
     * mceliece6960119's syndrome (mt = 1547 bits) and public-key rows
     * (n - mt = 5413 bits) are not whole bytes; the specification requires
     * the padding bits to be zero, and the reference refuses either input
     * otherwise.
     */
    if (P->mt % 8 != 0) {
        size_t row_bytes = (P->n - P->mt + 7) / 8;
        int ok;
        ct[ctl - 1] ^= 0x80;
        ok = pqc_kem_decaps(kem, ss2, ct, sk) != PQC_OK;
        ct[ctl - 1] ^= 0x80;
        pk[row_bytes - 1] ^= 0x80;
        ok &= pqc_kem_encaps(kem, ct, ss2, pk) != PQC_OK;
        pk[row_bytes - 1] ^= 0x80;
        printf("  %s  %s: nonzero padding bits in ct or pk are refused\n",
               ok ? "PASS" : "FAIL", P->alg);
        bad += !ok;
    }

    printf("        (%.1f s)\n", (double)(clock() - t0) / CLOCKS_PER_SEC);

    free(out.p); free(pk); free(sk); free(ct); free(ss); free(ss2);
    pqc_kem_free(kem);
    return (strcmp(got_hex, P->sha256) != 0) + (bad != 0);
}

int main(int argc, char **argv)
{
    static const mce_set_t S[] = {
        { "348864", "Classic-McEliece-348864", 3488, 12 * 64,
          "76351ed2e95a616ca76230bac579cead21012d89181c7398381d0bbe904ab92c" },
        { "460896", "Classic-McEliece-460896", 4608, 13 * 96,
          "fd785edfe1b721fb24fe159cb9f30cc17daec3d188d59a4bf47a83388880192e" },
        { "6688128", "Classic-McEliece-6688128", 6688, 13 * 128,
          "3f926328959729c61a11b11ab6326246a42d9b3e76943bba2625342ea33723e2" },
        { "6960119", "Classic-McEliece-6960119", 6960, 13 * 119,
          "e4d608fa9795c1a1704709ab9df3940ae1dbf0f708cc0dbdf76c8f3173088e46" },
        { "8192128", "Classic-McEliece-8192128", 8192, 13 * 128,
          "beb28fc0d1555a0028afeb6ebc72b8337f424a826be3d49b47759b8bda50db90" },
    };
    const char *only = argc > 1 ? argv[1] : NULL;
    const char *outdir = argc > 2 ? argv[2] : NULL;
    int failures = 0;
    size_t i;

    printf("Classic McEliece known-answer tests (official round-4 KATs)\n");
    if (pqc_init() != PQC_OK) return 2;
    if (nist_aes256_selftest() != 0) {
        printf("  FAIL  AES-256 does not match FIPS 197 C.3\n");
        return 1;
    }
    printf("  PASS  AES-256 (FIPS 197 C.3) for the NIST DRBG\n");
    for (i = 0; i < sizeof S / sizeof S[0]; i++)
        if (!only || strcmp(only, S[i].set) == 0)
            failures += run_set(&S[i], outdir);
    printf("%d failure(s)\n", failures);
    return failures ? 1 : 0;
}
