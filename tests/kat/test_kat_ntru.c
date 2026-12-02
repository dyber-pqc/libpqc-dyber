/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * NTRU known-answer test against the official round 3 KATs.
 *
 * For each parameter set this regenerates the complete response file --
 * 100 vectors of seed, pk, sk, ct, ss from NIST's AES-256 CTR DRBG, as the
 * submission's PQCgenKAT_kem.c does -- and compares its SHA-256 with that
 * of the official file:
 *
 *   KAT/ntruhps2048509/PQCkemKAT_935.rsp    (NTRU-HPS-2048-509)
 *   KAT/ntruhps2048677/PQCkemKAT_1234.rsp   (NTRU-HPS-2048-677)
 *   KAT/ntruhps4096821/PQCkemKAT_1590.rsp   (NTRU-HPS-4096-821)
 *   KAT/ntruhrss701/PQCkemKAT_1450.rsp      (NTRU-HRSS-701)
 *
 * from the round 3 NIST submission package,
 * https://ntru.org/release/NIST-PQ-Submission-NTRU-20201016.tar.gz
 * (SHA-256 a71686f095e9982b8c6e124b88496d6671d1a4d7a107404f3e3733cc8090d5c7).
 * Only the hashes are kept here. It also decapsulates every vector and
 * checks implicit rejection against an independent computation.
 *
 *   test_kat_ntru [SET] [OUTDIR]
 *
 * SET (e.g. ntruhps2048509) limits the run to one parameter set; OUTDIR
 * writes the regenerated files there, to diff against the official ones.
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
 * The implicit-rejection secret, computed from the specification rather
 * than the implementation: the last 32 bytes of the secret key are the
 * PRF key s, and K_bar = SHA3-256(s || c).
 */
static void rejection_secret(uint8_t out[32], const uint8_t *sk, size_t skl,
                             const uint8_t *ct, size_t ctl)
{
    uint8_t *buf = malloc(32 + ctl);
    if (!buf) { fprintf(stderr, "out of memory\n"); exit(2); }
    memcpy(buf, sk + skl - 32, 32);
    memcpy(buf + 32, ct, ctl);
    pqc_sha3_256(out, buf, 32 + ctl);
    free(buf);
}

static int run_set(const char *set, const char *alg, unsigned logq,
                   unsigned n, const char *expect_hex, const char *outdir)
{
    PQC_KEM *kem = pqc_kem_new(alg);
    uint8_t entropy[48], seeds[100][48], digest[32], *pk, *sk, *ct, *ss, *ss2;
    size_t pkl, skl, ctl, ssl, unused_bits;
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

    snprintf(line, sizeof line, "# %s\n\n", set);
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
        snprintf(path, sizeof path, "%s/%s-PQCkemKAT_%u.rsp", outdir, set,
                 (unsigned)skl);
        f = fopen(path, "wb");
        if (f) { fwrite(out.p, 1, out.len, f); fclose(f); }
    }

    printf("  %s  %s: regenerated %s/PQCkemKAT_%u.rsp, sha256 %s\n",
           strcmp(got_hex, expect_hex) == 0 ? "PASS" : "FAIL", alg, set,
           (unsigned)skl, got_hex);
    printf("  %s  %s: 100/100 vectors decapsulate to the encapsulated secret\n",
           bad_decaps ? "FAIL" : "PASS", alg);
    if (bad_decaps)
        printf("        (%d failed)\n", bad_decaps);

    /*
     * Implicit rejection, which the KATs do not exercise: a modified
     * ciphertext must decapsulate to K_bar (see rejection_secret). The
     * ciphertext packs log2(q) * (n - 1) bits; where that leaves unused
     * bits in the last byte, setting one must be rejected too. Uses the
     * last vector's keys.
     */
    unused_bits = 8 * ctl - (size_t)logq * (n - 1);
    {
        static const char *part[3] = { "the first bytes", "the middle",
                                       "an unused bit of the last byte" };
        size_t at[3];
        uint8_t mask[3];
        int j;
        at[0] = 10;          mask[0] = 0x01;
        at[1] = ctl / 2;     mask[1] = 0x40;
        at[2] = ctl - 1;     mask[2] = 0x80;
        for (j = 0; j < 3; j++) {
            uint8_t expect[32];
            int ok;
            if (j == 2 && unused_bits == 0) {
                printf("  SKIP  %s: no unused ciphertext bits\n", alg);
                continue;
            }
            ct[at[j]] ^= mask[j];
            rejection_secret(expect, sk, skl, ct, ctl);
            ok = pqc_kem_decaps(kem, ss2, ct, sk) == PQC_OK &&
                 memcmp(ss2, expect, 32) == 0 && memcmp(ss2, ss, 32) != 0;
            ct[at[j]] ^= mask[j];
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
    static const struct {
        const char *set;
        const char *alg;
        unsigned logq, n;
        const char *sha256;
    } S[] = {
        { "ntruhps2048509", "NTRU-HPS-2048-509", 11, 509,
          "f85cbfd585ee9e03feb10817f7a4ba42695a67af95db383c5ebbc2beab27e6bc" },
        { "ntruhps2048677", "NTRU-HPS-2048-677", 11, 677,
          "0e1d2eccfbc6e4f4d6f139b21de27417316202a5c113602d25704316aebb9303" },
        { "ntruhps4096821", "NTRU-HPS-4096-821", 12, 821,
          "95235f04c6206a82477fd5a877f184e99906d658a242dcd7ebb8337048129a4b" },
        { "ntruhrss701", "NTRU-HRSS-701", 13, 701,
          "1e7c8e02f7dc1a9796332d60d1b08995fff5dfe81f2ae7394ec2f4816dedf4b6" },
    };
    const char *only = argc > 1 ? argv[1] : NULL;
    const char *outdir = argc > 2 ? argv[2] : NULL;
    int failures = 0;
    size_t i;

    printf("NTRU known-answer tests (official round 3 KATs)\n");
    if (pqc_init() != PQC_OK) return 2;
    if (nist_aes256_selftest() != 0) {
        printf("  FAIL  AES-256 does not match FIPS 197 C.3\n");
        return 1;
    }
    printf("  PASS  AES-256 (FIPS 197 C.3) for the NIST DRBG\n");
    for (i = 0; i < sizeof S / sizeof S[0]; i++)
        if (!only || strcmp(only, S[i].set) == 0)
            failures += run_set(S[i].set, S[i].alg, S[i].logq, S[i].n,
                                S[i].sha256, outdir);
    printf("%d failure(s)\n", failures);
    return failures ? 1 : 0;
}
