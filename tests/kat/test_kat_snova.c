/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * SNOVA known-answer test against the official SNOVA Round 2 KATs.
 *
 * For each official parameter set this regenerates the complete response
 * file -- 100 vectors of seed, msg, pk, sk, sm from NIST's AES-256 CTR
 * DRBG, as the reference's nistkat/PQCgenKAT_sign.c does (the message of
 * count i is 33*(i+1) bytes, drawn from the master DRBG right after that
 * count's seed) -- and compares its SHA-256 with that of the official
 * file:
 *
 *   SNOVA_24_5_16_4_SSK/PQCsignKAT_SNOVA_24_5_4_SSK.rsp   (SNOVA-24-5-4)
 *   SNOVA_25_8_16_3_SSK/PQCsignKAT_SNOVA_25_8_3_SSK.rsp   (SNOVA-25-8-3)
 *
 * from https://github.com/PQCLAB-SNOVA/SNOVA_KAT, commit cdff5dee5c54
 * ("Round 2 KAT files" plus digests; CC0). Their SHAKE256 digests match
 * that repository's KAT-SHAKE256 file. Only the hashes are kept here.
 * Every signature must also verify, and must stop verifying when the
 * message, a signature byte or a public-key byte changes or the
 * signature is truncated.
 *
 * SNOVA-28-17-3 is not a SNOVA parameter set and has no official KATs;
 * it gets the round-trip and rejection checks only.
 *
 *   test_kat_snova [NAME] [OUTDIR]
 *
 * NAME (e.g. SNOVA-24-5-4) limits the run to one parameter set; OUTDIR
 * writes the regenerated files there, to diff against the official ones.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pqc/pqc.h"
#include "core/common/hash/sha2.h"
#include "nist_drbg.h"

#define NVEC 100
#define MAXMSG (33 * NVEC)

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

/* 1 if verification wrongly accepts, else 0. */
static int accepts(PQC_SIG *sig, const uint8_t *m, size_t ml,
                   const uint8_t *s, size_t sl, const uint8_t *pk)
{
    return pqc_sig_verify(sig, m, ml, s, sl, pk) == PQC_OK;
}

/*
 * Signs, verifies and checks rejection of a changed message, signature
 * (first, middle and last byte), public key and truncated signature,
 * with the keys in pk/sk. Returns the number of failed checks.
 */
static int check_rejections(PQC_SIG *sig, const uint8_t *pk, size_t pkl,
                            uint8_t *s, size_t sl, const uint8_t *m,
                            size_t ml)
{
    uint8_t *pk2 = malloc(pkl), *m2 = malloc(ml);
    size_t pos[3];
    int k, bad = 0;

    if (!pk2 || !m2) { fprintf(stderr, "out of memory\n"); exit(2); }
    memcpy(m2, m, ml);
    m2[ml - 1] ^= 0x01;
    bad += accepts(sig, m2, ml, s, sl, pk);

    pos[0] = 0; pos[1] = sl / 2; pos[2] = sl - 1;
    for (k = 0; k < 3; k++) {
        s[pos[k]] ^= 0x01;
        bad += accepts(sig, m, ml, s, sl, pk);
        s[pos[k]] ^= 0x01;
    }
    bad += accepts(sig, m, ml, s, sl - 1, pk);

    memcpy(pk2, pk, pkl);
    pk2[pkl / 2] ^= 0x01;
    bad += accepts(sig, m, ml, s, sl, pk2);

    free(pk2); free(m2);
    return bad;
}

static int run_set(const char *alg, const char *refname, const char *expect_hex,
                   const char *outdir)
{
    PQC_SIG *sig = pqc_sig_new(alg);
    uint8_t entropy[48], seeds[NVEC][48], digest[32], *pk, *sk, *s, *msg;
    size_t pkl, skl, sigmax, sl = 0, ml;
    sbuf_t out = {0};
    char line[96], got_hex[65];
    int i, bad_verify = 0, bad_reject = 0, failed;

    if (!sig) {
        printf("  SKIP  %s (not in this build)\n", alg);
        return 0;
    }
    pkl = pqc_sig_public_key_size(sig);
    skl = pqc_sig_secret_key_size(sig);
    sigmax = pqc_sig_max_signature_size(sig);
    pk = malloc(pkl); sk = malloc(skl); s = malloc(sigmax + MAXMSG);
    msg = malloc((size_t)NVEC * MAXMSG);
    if (!pk || !sk || !s || !msg) return 1;

    if (!expect_hex) {
        /* No official KATs: round trip and rejections only. */
        for (i = 0; i < 48; i++) entropy[i] = (uint8_t)i;
        nist_drbg_init(&drbg, entropy);
        pqc_set_rng(kat_rng, NULL);
        ml = 33;
        nist_drbg_randombytes(&drbg, msg, ml);
        failed = pqc_sig_keygen(sig, pk, sk) != PQC_OK ||
                 pqc_sig_sign(sig, s, &sl, msg, ml, sk) != PQC_OK ||
                 sl != sigmax ||
                 pqc_sig_verify(sig, msg, ml, s, sl, pk) != PQC_OK;
        pqc_set_rng(NULL, NULL);
        if (!failed)
            bad_reject = check_rejections(sig, pk, pkl, s, sl, msg, ml);
        printf("  NOTE  %s: not a SNOVA parameter set, no official KATs\n", alg);
        printf("  %s  %s: sign/verify round trip and rejections\n",
               failed || bad_reject ? "FAIL" : "PASS", alg);
        free(pk); free(sk); free(s); free(msg);
        pqc_sig_free(sig);
        return failed || bad_reject;
    }

    /*
     * Master DRBG on 0..47; per count one 48-byte seed, then the
     * 33*(i+1)-byte message (PQCgenKAT_sign.c writes the .req file so).
     */
    for (i = 0; i < 48; i++) entropy[i] = (uint8_t)i;
    nist_drbg_init(&drbg, entropy);
    for (i = 0; i < NVEC; i++) {
        nist_drbg_randombytes(&drbg, seeds[i], 48);
        nist_drbg_randombytes(&drbg, msg + (size_t)i * MAXMSG,
                              33 * (size_t)(i + 1));
    }

    snprintf(line, sizeof line, "# %s\n\n", refname);
    puts_(&out, line);
    pqc_set_rng(kat_rng, NULL);
    for (i = 0; i < NVEC; i++) {
        const uint8_t *m = msg + (size_t)i * MAXMSG;
        ml = 33 * (size_t)(i + 1);
        snprintf(line, sizeof line, "count = %d\n", i);
        puts_(&out, line);
        put_hex(&out, "seed", seeds[i], 48);
        snprintf(line, sizeof line, "mlen = %zu\n", ml);
        puts_(&out, line);
        put_hex(&out, "msg", m, ml);
        nist_drbg_init(&drbg, seeds[i]);
        if (pqc_sig_keygen(sig, pk, sk) != PQC_OK ||
            pqc_sig_sign(sig, s, &sl, m, ml, sk) != PQC_OK ||
            sl != sigmax) {
            printf("  FAIL  %s count %d: keygen/sign error\n", alg, i);
            pqc_set_rng(NULL, NULL);
            return 1;
        }
        put_hex(&out, "pk", pk, pkl);
        put_hex(&out, "sk", sk, skl);
        /* sm = signature || message, as crypto_sign() returns it */
        memcpy(s + sl, m, ml);
        snprintf(line, sizeof line, "smlen = %zu\n", sl + ml);
        puts_(&out, line);
        put_hex(&out, "sm", s, sl + ml);
        puts_(&out, "\n");
        if (pqc_sig_verify(sig, m, ml, s, sl, pk) != PQC_OK)
            bad_verify++;
        /* The rejection checks on a few vectors (they are not cheap). */
        if (i % 25 == 0)
            bad_reject += check_rejections(sig, pk, pkl, s, sl, m, ml);
    }
    pqc_set_rng(NULL, NULL);

    pqc_sha256(digest, (const uint8_t *)out.p, out.len);
    for (i = 0; i < 32; i++)
        snprintf(got_hex + 2 * i, 3, "%02x", digest[i]);

    if (outdir) {
        char path[512];
        FILE *f;
        snprintf(path, sizeof path, "%s/PQCsignKAT_%s_SSK.rsp", outdir, refname);
        f = fopen(path, "wb");
        if (f) { fwrite(out.p, 1, out.len, f); fclose(f); }
    }

    printf("  %s  %s: regenerated PQCsignKAT_%s_SSK.rsp, sha256 %s\n",
           strcmp(got_hex, expect_hex) == 0 ? "PASS" : "FAIL", alg, refname,
           got_hex);
    printf("  %s  %s: %d/%d signatures verify\n",
           bad_verify ? "FAIL" : "PASS", alg, NVEC - bad_verify, NVEC);
    printf("  %s  %s: changed message, signature, public key and truncated "
           "signature are rejected\n", bad_reject ? "FAIL" : "PASS", alg);

    free(out.p); free(pk); free(sk); free(s); free(msg);
    pqc_sig_free(sig);
    return (strcmp(got_hex, expect_hex) != 0) + (bad_verify != 0) +
           (bad_reject != 0);
}

int main(int argc, char **argv)
{
    static const struct {
        const char *alg, *refname, *sha256;
    } P[] = {
        { "SNOVA-24-5-4", "SNOVA_24_5_4",
          "d7e629c902968a6aff1717a74c85e242bb4ba9ffbd3971948d82bc474257cb27" },
        { "SNOVA-25-8-3", "SNOVA_25_8_3",
          "421ae43fc07e3d966f1e09844795f762293142b37f5738bc838a2aea9522c7c0" },
        { "SNOVA-28-17-3", NULL, NULL },
    };
    const char *only = argc > 1 ? argv[1] : NULL;
    const char *outdir = argc > 2 ? argv[2] : NULL;
    int failures = 0;
    size_t i;

    printf("SNOVA known-answer tests (official SNOVA Round 2 KATs, SSK)\n");
    if (pqc_init() != PQC_OK) return 2;
    /* SNOVA is still marked experimental while SNOVA-28-17-3 has no KATs. */
    pqc_set_experimental(1);
    if (nist_aes256_selftest() != 0) {
        printf("  FAIL  AES-256 does not match FIPS 197 C.3\n");
        return 1;
    }
    printf("  PASS  AES-256 (FIPS 197 C.3) for the NIST DRBG\n");
    for (i = 0; i < sizeof P / sizeof P[0]; i++)
        if (!only || strcmp(only, P[i].alg) == 0)
            failures += run_set(P[i].alg, P[i].refname, P[i].sha256, outdir);
    printf("%d failure(s)\n", failures);
    return failures ? 1 : 0;
}
