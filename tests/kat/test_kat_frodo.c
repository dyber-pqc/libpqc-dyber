/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * FrodoKEM known-answer test against the official KATs.
 *
 * The library's FrodoKEM-640/976/1344-AES/SHAKE are the NIST round 3
 * FrodoKEM, which the FrodoKEM team's v1.0 release calls eFrodoKEM (the
 * ephemeral variant of the ISO proposal; same algorithm, same encodings,
 * same KATs). The salted FrodoKEM of the ISO proposal is a different
 * algorithm (its ciphertexts carry a salt) and is not implemented.
 *
 * For each parameter set this regenerates the complete response file --
 * 100 vectors of seed, pk, sk, ct, ss from NIST's AES-256 CTR DRBG, as
 * the reference's tests/PQCtestKAT_kem*.c do -- and compares its SHA-256
 * with that of the official file:
 *
 *   eFrodoKEM/KAT/PQCkemKAT_19888.rsp         (FrodoKEM-640-AES)
 *   eFrodoKEM/KAT/PQCkemKAT_19888_shake.rsp   (FrodoKEM-640-SHAKE)
 *   eFrodoKEM/KAT/PQCkemKAT_31296.rsp         (FrodoKEM-976-AES)
 *   eFrodoKEM/KAT/PQCkemKAT_31296_shake.rsp   (FrodoKEM-976-SHAKE)
 *   eFrodoKEM/KAT/PQCkemKAT_43088.rsp         (FrodoKEM-1344-AES)
 *   eFrodoKEM/KAT/PQCkemKAT_43088_shake.rsp   (FrodoKEM-1344-SHAKE)
 *
 * from https://github.com/microsoft/PQCrypto-LWEKE, tag v1.0 (commit
 * a2f9dec8917c; archive v1.0.tar.gz, SHA-256
 * 545a94127029434505515a176283df0e9f474a2c2a6290bfa5bb2c52e9a551d4).
 * The six files are byte-identical to the round 3 KAT/ files at commit
 * d54ed0963241 of the same repository (the code NIST evaluated in round
 * 3). Only the hashes are kept here. The test also decapsulates every
 * vector and checks implicit rejection against an independent
 * computation.
 *
 *   test_kat_frodo [NAME] [OUTDIR]
 *
 * NAME (e.g. FrodoKEM-640-AES) limits the run to one parameter set;
 * OUTDIR writes the regenerated files there, to diff against the
 * official ones.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pqc/pqc.h"
#include "core/common/hash/sha2.h"
#include "core/common/hash/sha3.h"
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

/*
 * The implicit-rejection secret, from the specification rather than the
 * implementation: with s the first len_ss bytes of the secret key,
 *   ss = SHAKE(c1 || c2 || s)
 * truncated to len_ss bytes, where SHAKE is SHAKE128 for FrodoKEM-640
 * and SHAKE256 for FrodoKEM-976 and -1344 (round 3 specification,
 * Algorithm 15, and Table 3).
 */
static void rejection_secret(uint8_t *out, size_t ssl, int shake128,
                             const uint8_t *sk, const uint8_t *ct, size_t ctl)
{
    uint8_t *buf = malloc(ctl + ssl);
    if (!buf) { fprintf(stderr, "out of memory\n"); exit(2); }
    memcpy(buf, ct, ctl);
    memcpy(buf + ctl, sk, ssl);
    if (shake128)
        pqc_shake128(out, ssl, buf, ctl + ssl);
    else
        pqc_shake256(out, ssl, buf, ctl + ssl);
    free(buf);
}

typedef struct {
    const char *alg;
    const char *file;
    int shake128;          /* FrodoKEM-640 uses SHAKE128 throughout */
    const char *sha256;
} frodo_set_t;

static int run_set(const frodo_set_t *S, const char *outdir)
{
    PQC_KEM *kem = pqc_kem_new(S->alg);
    uint8_t entropy[48], seeds[100][48], digest[32], *pk, *sk, *ct, *ss, *ss2;
    size_t pkl, skl, ctl, ssl;
    sbuf_t out = {0};
    char line[64], got_hex[65];
    int i, bad_decaps = 0, failures;

    if (!kem) {
        printf("  SKIP  %s (not in this build)\n", S->alg);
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

    snprintf(line, sizeof line, "# %s\n\n", S->alg);
    puts_(&out, line);
    pqc_set_rng(kat_rng, NULL);
    for (i = 0; i < 100; i++) {
        snprintf(line, sizeof line, "count = %d\n", i);
        puts_(&out, line);
        put_hex(&out, "seed", seeds[i], 48);
        nist_drbg_init(&drbg, seeds[i]);
        if (pqc_kem_keygen(kem, pk, sk) != PQC_OK ||
            pqc_kem_encaps(kem, ct, ss, pk) != PQC_OK) {
            printf("  FAIL  %s count %d: keygen/encaps error\n", S->alg, i);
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
        snprintf(path, sizeof path, "%s/%s", outdir, S->file);
        f = fopen(path, "wb");
        if (f) { fwrite(out.p, 1, out.len, f); fclose(f); }
    }

    failures = strcmp(got_hex, S->sha256) != 0;
    printf("  %s  %s: regenerated %s, sha256 %s\n",
           failures ? "FAIL" : "PASS", S->alg, S->file, got_hex);
    printf("  %s  %s: 100/100 vectors decapsulate to the encapsulated secret\n",
           bad_decaps ? "FAIL" : "PASS", S->alg);
    if (bad_decaps)
        printf("        (%d failed)\n", bad_decaps);

    /*
     * Implicit rejection, which the KATs do not exercise: a ciphertext
     * modified in C1 (B') or in C2 (C) must decapsulate to
     * SHAKE(ct' || s). Uses the last vector's keys.
     */
    {
        static const char *part[2] = { "C1", "C2" };
        size_t at[2];
        int j;
        at[0] = 10;          /* inside C1 */
        at[1] = ctl - 3;     /* inside C2 */
        for (j = 0; j < 2; j++) {
            uint8_t expect[32];
            int ok;
            ct[at[j]] ^= 0x01;
            rejection_secret(expect, ssl, S->shake128, sk, ct, ctl);
            ok = pqc_kem_decaps(kem, ss2, ct, sk) == PQC_OK &&
                 memcmp(ss2, expect, ssl) == 0 && memcmp(ss2, ss, ssl) != 0;
            ct[at[j]] ^= 0x01;
            printf("  %s  %s: ciphertext modified in %s gives SHAKE(ct || s)\n",
                   ok ? "PASS" : "FAIL", S->alg, part[j]);
            bad_decaps += !ok;
        }
    }

    free(out.p); free(pk); free(sk); free(ct); free(ss); free(ss2);
    pqc_kem_free(kem);
    return failures + (bad_decaps != 0);
}

int main(int argc, char **argv)
{
    static const frodo_set_t L[] = {
        { "FrodoKEM-640-AES", "PQCkemKAT_19888.rsp", 1,
          "d1e69503e9042f9484b6e01a466865baa607471c63d7e45d2409f639ba161206" },
        { "FrodoKEM-640-SHAKE", "PQCkemKAT_19888_shake.rsp", 1,
          "604a10cfc871dfaed9cb5b057c644ab03b16852cea7f39bc7f9831513b5b1cfa" },
        { "FrodoKEM-976-AES", "PQCkemKAT_31296.rsp", 0,
          "32ed6b1622c845b487c3170ce6878df7baae07e90bd2819a19e5960ce04a55f7" },
        { "FrodoKEM-976-SHAKE", "PQCkemKAT_31296_shake.rsp", 0,
          "32b0ad60047273fb52696f0516acac7ed083e31f5478b416d579ae5e8d8e734c" },
        { "FrodoKEM-1344-AES", "PQCkemKAT_43088.rsp", 0,
          "9756f7c8cc88d7048ff6e81fa66425bb1392e35c1d30016c190dba17de15221a" },
        { "FrodoKEM-1344-SHAKE", "PQCkemKAT_43088_shake.rsp", 0,
          "591adc09a718afbc0ac36e1f57a191e557fe4eec7899e078104b9706b75e2f96" },
    };
    const char *only = argc > 1 ? argv[1] : NULL;
    const char *outdir = argc > 2 ? argv[2] : NULL;
    int failures = 0, ran = 0;
    size_t i;

    printf("FrodoKEM known-answer tests (official round 3 / eFrodoKEM v1.0 KATs)\n");
    if (pqc_init() != PQC_OK) return 2;
    if (nist_aes256_selftest() != 0) {
        printf("  FAIL  AES-256 does not match FIPS 197 C.3\n");
        return 1;
    }
    printf("  PASS  AES-256 (FIPS 197 C.3) for the NIST DRBG\n");
    for (i = 0; i < sizeof L / sizeof L[0]; i++) {
        if (only && strcmp(only, "all") != 0 && strcmp(only, L[i].alg) != 0)
            continue;
        ran++;
        failures += run_set(&L[i], outdir);
    }
    if (!ran) {
        printf("  FAIL  no parameter set named %s\n", only);
        return 1;
    }
    printf("%d failure(s)\n", failures);
    return failures ? 1 : 0;
}
