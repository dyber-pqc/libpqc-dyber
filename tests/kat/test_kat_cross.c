/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * CROSS known-answer test against the official CROSS v2.2 KATs.
 *
 * For each parameter set this regenerates the complete response file --
 * 100 vectors of seed, msg, pk, sk and signed message from NIST's AES-256
 * CTR DRBG, as the reference's
 * Additional_Implementations/KAT_Generation/lib/PQCgenKAT_sign.c does --
 * and compares its SHA-512 with the one the CROSS team publishes for the
 * official file in KAT/sha_512_sum_KATs:
 *
 *   PQCsignKAT_77_18432.rsp    CROSS-RSDP-128-fast   (cat. 1, RSDP, SPEED)
 *   PQCsignKAT_77_12432.rsp    CROSS-RSDP-128-small  (cat. 1, RSDP, SIG_SIZE)
 *   PQCsignKAT_115_41406.rsp   CROSS-RSDP-192-fast   (cat. 3, RSDP, SPEED)
 *   PQCsignKAT_115_28391.rsp   CROSS-RSDP-192-small  (cat. 3, RSDP, SIG_SIZE)
 *   PQCsignKAT_153_74590.rsp   CROSS-RSDP-256-fast   (cat. 5, RSDP, SPEED)
 *   PQCsignKAT_153_50818.rsp   CROSS-RSDP-256-small  (cat. 5, RSDP, SIG_SIZE)
 *
 * from https://github.com/CROSS-signature/CROSS-implementation, tag v2.2
 * (commit b2a84251c83840e016aaaabc5ca82fafc91ee5ef; archive
 * CROSS-implementation-v2.2.tar.gz, SHA-256
 * 7e0f17cb8d6e3465e08caba435be95d201157a75d8d63459de7b050cd80112d5).
 * The repository publishes only these hashes, not the files; the
 * request file, the same for every parameter set, is checked too. The
 * test also verifies every signature and rejects modified and truncated
 * ones.
 *
 *   test_kat_cross [NAME] [OUTDIR]
 *
 * NAME (e.g. CROSS-RSDP-192-small) limits the run to one parameter set;
 * OUTDIR writes the regenerated files there.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "pqc/pqc.h"
#include "core/common/hash/sha2.h"
#include "nist_drbg.h"

#define NVEC 100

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

/* fprintBstr() of PQCgenKAT_sign.c: "LABEL = " and upper-case hex. */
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
    if (n == 0) puts_(b, "00");
    puts_(b, "\n");
}

static void sha512_hex(char out[129], const sbuf_t *b)
{
    uint8_t d[64];
    int i;
    pqc_sha512(d, (const uint8_t *)b->p, b->len);
    for (i = 0; i < 64; i++)
        snprintf(out + 2 * i, 3, "%02x", d[i]);
}

static void write_file(const char *outdir, const char *name, const sbuf_t *b)
{
    char path[512];
    FILE *f;
    if (!outdir) return;
    snprintf(path, sizeof path, "%s/%s", outdir, name);
    f = fopen(path, "wb");
    if (f) { fwrite(b->p, 1, b->len, f); fclose(f); }
}

/* The inputs PQCgenKAT_sign.c draws from the master DRBG (seeded 0..47). */
static uint8_t seeds[NVEC][48];
static uint8_t msgs[NVEC][33 * NVEC];

static size_t mlen_of(int i) { return (size_t)33 * (size_t)(i + 1); }

static void draw_inputs(void)
{
    uint8_t entropy[48];
    int i;
    for (i = 0; i < 48; i++) entropy[i] = (uint8_t)i;
    nist_drbg_init(&drbg, entropy);
    for (i = 0; i < NVEC; i++) {
        nist_drbg_randombytes(&drbg, seeds[i], 48);
        nist_drbg_randombytes(&drbg, msgs[i], mlen_of(i));
    }
}

static int check_request(const char *outdir)
{
    static const char expect[] =
        "a87eccf3d19fd50883d3a2c21435ac031e998c7d20f9ba81da57a70b9709f99b"
        "77fef37cae8856740002e15c46d2873348a9b37ad07a59659076b5e8a46a8458";
    sbuf_t out = {0};
    char line[64], got[129];
    int i, ok;

    for (i = 0; i < NVEC; i++) {
        snprintf(line, sizeof line, "count = %d\n", i);
        puts_(&out, line);
        put_hex(&out, "seed", seeds[i], 48);
        snprintf(line, sizeof line, "mlen = %u\n", (unsigned)mlen_of(i));
        puts_(&out, line);
        put_hex(&out, "msg", msgs[i], mlen_of(i));
        puts_(&out, "pk =\nsk =\nsmlen =\nsm =\n\n");
    }
    sha512_hex(got, &out);
    write_file(outdir, "PQCsignKAT.req", &out);
    ok = strcmp(got, expect) == 0;
    printf("  %s  regenerated PQCsignKAT_*.req (all sets), sha512 %.16s...\n",
           ok ? "PASS" : "FAIL", got);
    free(out.p);
    return !ok;
}

static int run_set(const char *alg, size_t pkl_expect, size_t sigl_expect,
                   const char *expect, const char *outdir)
{
    PQC_SIG *sig = pqc_sig_new(alg);
    uint8_t *pk, *sk, *sm;
    size_t pkl, skl, maxl, siglen = 0;
    sbuf_t out = {0};
    char line[96], got[129], fname[64];
    int i, bad_verify = 0, failures = 0;
    clock_t t0 = clock();

    if (!sig) {
        printf("  FAIL  %s is not registered\n", alg);
        return 1;
    }
    pkl = pqc_sig_public_key_size(sig);
    skl = pqc_sig_secret_key_size(sig);
    maxl = pqc_sig_max_signature_size(sig);
    if (pkl != pkl_expect || maxl != sigl_expect) {
        printf("  FAIL  %s: pk %u / sig %u bytes, the KAT has %u / %u\n", alg,
               (unsigned)pkl, (unsigned)maxl, (unsigned)pkl_expect,
               (unsigned)sigl_expect);
        pqc_sig_free(sig);
        return 1;
    }
    pk = malloc(pkl); sk = malloc(skl); sm = malloc(33 * NVEC + maxl);
    if (!pk || !sk || !sm) return 1;

    puts_(&out, "# CROSS\n\n");
    pqc_set_rng(kat_rng, NULL);
    for (i = 0; i < NVEC; i++) {
        size_t mlen = mlen_of(i);
        snprintf(line, sizeof line, "count = %d\n", i);
        puts_(&out, line);
        put_hex(&out, "seed", seeds[i], 48);
        snprintf(line, sizeof line, "mlen = %u\n", (unsigned)mlen);
        puts_(&out, line);
        put_hex(&out, "msg", msgs[i], mlen);

        nist_drbg_init(&drbg, seeds[i]);
        /* crypto_sign(): sm = m || signature. */
        memcpy(sm, msgs[i], mlen);
        if (pqc_sig_keygen(sig, pk, sk) != PQC_OK ||
            pqc_sig_sign(sig, sm + mlen, &siglen, msgs[i], mlen, sk) != PQC_OK ||
            siglen != maxl) {
            printf("  FAIL  %s count %d: keygen/sign error\n", alg, i);
            pqc_set_rng(NULL, NULL);
            return 1;
        }
        put_hex(&out, "pk", pk, pkl);
        put_hex(&out, "sk", sk, skl);
        snprintf(line, sizeof line, "smlen = %u\n", (unsigned)(mlen + siglen));
        puts_(&out, line);
        put_hex(&out, "sm", sm, mlen + siglen);
        puts_(&out, "\n");
        if (pqc_sig_verify(sig, msgs[i], mlen, sm + mlen, siglen, pk) != PQC_OK)
            bad_verify++;
    }
    pqc_set_rng(NULL, NULL);

    sha512_hex(got, &out);
    snprintf(fname, sizeof fname, "PQCsignKAT_%u_%u.rsp", (unsigned)pkl,
             (unsigned)maxl);
    write_file(outdir, fname, &out);
    failures += strcmp(got, expect) != 0;
    printf("  %s  %s: regenerated %s, sha512 %.16s... (%.1f s)\n",
           strcmp(got, expect) == 0 ? "PASS" : "FAIL", alg, fname, got,
           (double)(clock() - t0) / CLOCKS_PER_SEC);
    printf("  %s  %s: %d/%d signatures verify\n", bad_verify ? "FAIL" : "PASS",
           alg, NVEC - bad_verify, NVEC);
    failures += bad_verify != 0;

    /*
     * Rejection, which the KATs do not exercise (last vector's keys and
     * signature): a flipped bit in the salt, in the middle and in the last
     * byte of the signature, in the message and in the public key's
     * syndrome; and a signature one byte short.
     */
    {
        uint8_t *s = sm + mlen_of(NVEC - 1);
        size_t mlen = mlen_of(NVEC - 1);
        const size_t at[3] = { 0, maxl / 2, maxl - 1 };
        int j, ok = 1;
        for (j = 0; j < 3; j++) {
            s[at[j]] ^= 0x01;
            ok &= pqc_sig_verify(sig, msgs[NVEC - 1], mlen, s, siglen, pk) != PQC_OK;
            s[at[j]] ^= 0x01;
        }
        msgs[NVEC - 1][0] ^= 0x01;
        ok &= pqc_sig_verify(sig, msgs[NVEC - 1], mlen, s, siglen, pk) != PQC_OK;
        msgs[NVEC - 1][0] ^= 0x01;
        pk[pkl - 1] ^= 0x01;
        ok &= pqc_sig_verify(sig, msgs[NVEC - 1], mlen, s, siglen, pk) != PQC_OK;
        pk[pkl - 1] ^= 0x01;
        ok &= pqc_sig_verify(sig, msgs[NVEC - 1], mlen, s, siglen - 1, pk) != PQC_OK;
        ok &= pqc_sig_verify(sig, msgs[NVEC - 1], mlen, s, siglen, pk) == PQC_OK;
        printf("  %s  %s: modified signature, message, key and a truncated "
               "signature are rejected\n", ok ? "PASS" : "FAIL", alg);
        failures += !ok;
    }

    free(out.p); free(pk); free(sk); free(sm);
    pqc_sig_free(sig);
    return failures;
}

int main(int argc, char **argv)
{
    static const struct {
        const char *alg;
        size_t pk, sig;
        const char *sha512;
    } S[] = {
        { "CROSS-RSDP-128-fast", 77, 18432,
          "57e2a5a1046dd15ca9bb8c6382d5eb6df8cb65d9ed57f1f81dfe497cfa13a4be"
          "c4b26119323123a669fdfd9f7b1b2d4c451292e5802f7c7aabde399b0701dace" },
        { "CROSS-RSDP-128-small", 77, 12432,
          "6e0f8ee1443664b42bc2bac98560c6bedb685f35d71f1cd9ffa9f3eec876d81e"
          "07a036f5a5213d529dba81dae72e5d896ac596c22ce4e9a0c7a759107ababe2a" },
        { "CROSS-RSDP-192-fast", 115, 41406,
          "9f4dbf2139c17e79eb5c4b3a788b069c9f9adcf1481c719d1c948aa75d44893b"
          "2ef9f7b8f0c7711c1825b9e5c74bce8e6d657be358e412b72e007a48c1b08ae2" },
        { "CROSS-RSDP-192-small", 115, 28391,
          "f8c3c8b9721242bed18cfae7a392ed76e7b9ceff11491947164ea197afc2d89b"
          "72a6a5014725e1ba51643a11cb4ddd88e3f9bcacbeacb9b5139c247e699cce80" },
        { "CROSS-RSDP-256-fast", 153, 74590,
          "1422fa5b05aff4b0345f52fd6a38d6e774d92385f3e89e7d6b06112f3bfa1824"
          "4ad014e423eece15d913958ee5f375a2d917a09200fc31e8c4a4fff3f613bf7d" },
        { "CROSS-RSDP-256-small", 153, 50818,
          "ac5e823525d56859bd7c960c55f6df3addad38c775db6ef24aec18cde9d0d6ad"
          "c9002a9e93229571f4e7890e61370ef97165b44ec809688c6f8b028d183cce7d" },
    };
    const char *only = argc > 1 && strcmp(argv[1], "all") != 0 ? argv[1] : NULL;
    const char *outdir = argc > 2 ? argv[2] : NULL;
    int failures = 0;
    size_t i;

    printf("CROSS known-answer tests (official CROSS v2.2 KATs)\n");
    if (pqc_init() != PQC_OK) return 2;
    if (nist_aes256_selftest() != 0) {
        printf("  FAIL  AES-256 does not match FIPS 197 C.3\n");
        return 1;
    }
    printf("  PASS  AES-256 (FIPS 197 C.3) for the NIST DRBG\n");
    draw_inputs();
    failures += check_request(outdir);
    for (i = 0; i < sizeof S / sizeof S[0]; i++)
        if (!only || strcmp(only, S[i].alg) == 0)
            failures += run_set(S[i].alg, S[i].pk, S[i].sig, S[i].sha512,
                                outdir);
    printf("%d failure(s)\n", failures);
    return failures ? 1 : 0;
}
