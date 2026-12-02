/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * FN-DSA known-answer test against the official Falcon round 3 KATs.
 *
 * For each parameter set this regenerates the complete response file --
 * 100 vectors of seed, mlen, msg, pk, sk, smlen, sm from NIST's AES-256
 * CTR DRBG, as the submission's KAT/generator/PQCgenKAT_sign.c does --
 * and compares its SHA-256 with that of the official file:
 *
 *   KAT/falcon512-KAT.rsp    (FN-DSA-512)
 *   KAT/falcon1024-KAT.rsp   (FN-DSA-1024)
 *
 * from falcon-round3.zip, https://falcon-sign.info/ (SHA-256
 * d625407dbda9e5835f610aaeba1147e029988a6610e0107dfd292033138e1d47).
 * Only the hashes are kept here.
 *
 * The library signs in the detached format
 *     0x30 + logn | nonce (40 bytes) | compressed s2
 * and the KAT files hold the NIST signed message
 *     len (2 bytes, big-endian) | nonce | msg | 0x20 + logn | compressed s2
 * where len counts the header byte and s2. This test builds the second
 * from the first; both carry the same nonce and s2. It also verifies every
 * signature and checks that changed signatures are rejected.
 *
 *   test_kat_fndsa [512|1024] [OUTDIR]
 *
 * The first argument limits the run to one parameter set; OUTDIR writes
 * the regenerated files there, to diff against the official ones.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pqc/pqc.h"
#include "core/common/hash/sha2.h"
#include "nist_drbg.h"

#define NONCELEN 40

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

static int run_set(unsigned n, const char *alg, const char *expect_hex,
                   const char *outdir)
{
    PQC_SIG *sig = pqc_sig_new(alg);
    uint8_t entropy[48], seeds[100][48], digest[32];
    uint8_t *msgs[100], *pk, *sk, *s, *sm;
    size_t pkl, skl, sl_max, sl, sml;
    unsigned logn = n == 512 ? 9 : 10;
    sbuf_t out = {0};
    char line[64], got_hex[65];
    int i, bad_verify = 0, bad_reject = 0;

    if (!sig) {
        printf("  SKIP  %s (not in this build)\n", alg);
        return 0;
    }
    pkl = pqc_sig_public_key_size(sig);
    skl = pqc_sig_secret_key_size(sig);
    sl_max = pqc_sig_max_signature_size(sig);
    pk = malloc(pkl); sk = malloc(skl); s = malloc(sl_max);
    sm = malloc(2 + 33 * 100 + sl_max);
    if (!pk || !sk || !s || !sm) return 1;

    /*
     * Master DRBG on 0..47: per count, a 48-byte seed and then a message
     * of 33 * (count + 1) bytes (PQCgenKAT_sign).
     */
    for (i = 0; i < 48; i++) entropy[i] = (uint8_t)i;
    nist_drbg_init(&drbg, entropy);
    for (i = 0; i < 100; i++) {
        nist_drbg_randombytes(&drbg, seeds[i], 48);
        msgs[i] = malloc(33 * (size_t)(i + 1));
        if (!msgs[i]) return 1;
        nist_drbg_randombytes(&drbg, msgs[i], 33 * (size_t)(i + 1));
    }

    snprintf(line, sizeof line, "# Falcon-%u\n\n", n);
    puts_(&out, line);
    pqc_set_rng(kat_rng, NULL);
    for (i = 0; i < 100; i++) {
        size_t mlen = 33 * (size_t)(i + 1), s2len;

        snprintf(line, sizeof line, "count = %d\n", i);
        puts_(&out, line);
        put_hex(&out, "seed", seeds[i], 48);
        snprintf(line, sizeof line, "mlen = %u\n", (unsigned)mlen);
        puts_(&out, line);
        put_hex(&out, "msg", msgs[i], mlen);

        nist_drbg_init(&drbg, seeds[i]);
        if (pqc_sig_keygen(sig, pk, sk) != PQC_OK ||
            pqc_sig_sign(sig, s, &sl, msgs[i], mlen, sk) != PQC_OK ||
            sl < 1 + NONCELEN + 1 || s[0] != 0x30 + logn) {
            printf("  FAIL  %s count %d: keygen/sign error\n", alg, i);
            pqc_set_rng(NULL, NULL);
            return 1;
        }
        put_hex(&out, "pk", pk, pkl);
        put_hex(&out, "sk", sk, skl);

        /* Detached signature -> NIST signed message. */
        s2len = sl - 1 - NONCELEN;
        sm[0] = (uint8_t)((1 + s2len) >> 8);
        sm[1] = (uint8_t)(1 + s2len);
        memcpy(sm + 2, s + 1, NONCELEN);
        memcpy(sm + 2 + NONCELEN, msgs[i], mlen);
        sm[2 + NONCELEN + mlen] = (uint8_t)(0x20 + logn);
        memcpy(sm + 2 + NONCELEN + mlen + 1, s + 1 + NONCELEN, s2len);
        sml = 2 + NONCELEN + mlen + 1 + s2len;
        snprintf(line, sizeof line, "smlen = %u\n", (unsigned)sml);
        puts_(&out, line);
        put_hex(&out, "sm", sm, sml);
        puts_(&out, "\n");

        if (pqc_sig_verify(sig, msgs[i], mlen, s, sl, pk) != PQC_OK)
            bad_verify++;
        /* A changed nonce, s2 or message, and a truncated s2. */
        s[1 + i % NONCELEN] ^= 0x01;
        bad_reject += pqc_sig_verify(sig, msgs[i], mlen, s, sl, pk) == PQC_OK;
        s[1 + i % NONCELEN] ^= 0x01;
        s[1 + NONCELEN + (size_t)i % s2len] ^= 0x10;
        bad_reject += pqc_sig_verify(sig, msgs[i], mlen, s, sl, pk) == PQC_OK;
        s[1 + NONCELEN + (size_t)i % s2len] ^= 0x10;
        msgs[i][0] ^= 0x80;
        bad_reject += pqc_sig_verify(sig, msgs[i], mlen, s, sl, pk) == PQC_OK;
        msgs[i][0] ^= 0x80;
        bad_reject += pqc_sig_verify(sig, msgs[i], mlen, s, sl - 1, pk) == PQC_OK;
    }
    pqc_set_rng(NULL, NULL);

    pqc_sha256(digest, (const uint8_t *)out.p, out.len);
    for (i = 0; i < 32; i++)
        snprintf(got_hex + 2 * i, 3, "%02x", digest[i]);

    if (outdir) {
        char path[512];
        FILE *f;
        snprintf(path, sizeof path, "%s/falcon%u-KAT.rsp", outdir, n);
        f = fopen(path, "wb");
        if (f) { fwrite(out.p, 1, out.len, f); fclose(f); }
    }

    printf("  %s  %s: regenerated falcon%u-KAT.rsp, sha256 %s\n",
           strcmp(got_hex, expect_hex) == 0 ? "PASS" : "FAIL", alg, n,
           got_hex);
    printf("  %s  %s: 100/100 signatures verify\n",
           bad_verify ? "FAIL" : "PASS", alg);
    if (bad_verify)
        printf("        (%d failed)\n", bad_verify);
    printf("  %s  %s: changed nonce, s2 or message and truncated s2 rejected\n",
           bad_reject ? "FAIL" : "PASS", alg);
    if (bad_reject)
        printf("        (%d accepted)\n", bad_reject);

    for (i = 0; i < 100; i++) free(msgs[i]);
    free(out.p); free(pk); free(sk); free(s); free(sm);
    pqc_sig_free(sig);
    return (strcmp(got_hex, expect_hex) != 0) + (bad_verify != 0) +
           (bad_reject != 0);
}

int main(int argc, char **argv)
{
    static const struct {
        unsigned n;
        const char *alg;
        const char *sha256;
    } S[] = {
        { 512, "FN-DSA-512",
          "dd75c946fdedef4ec46a2bee7e10c65c9126f1a839b9ced6921fd45f7354b5cd" },
        { 1024, "FN-DSA-1024",
          "036a0bf5260573cec44977284dfef756cd1143db9961b981bd1fb55828acb20d" },
    };
    unsigned only = argc > 1 ? (unsigned)atoi(argv[1]) : 0;
    const char *outdir = argc > 2 ? argv[2] : NULL;
    int failures = 0;
    size_t i;

    printf("FN-DSA known-answer tests (official Falcon round 3 KATs)\n");
    if (pqc_init() != PQC_OK) return 2;
    if (nist_aes256_selftest() != 0) {
        printf("  FAIL  AES-256 does not match FIPS 197 C.3\n");
        return 1;
    }
    printf("  PASS  AES-256 (FIPS 197 C.3) for the NIST DRBG\n");
    for (i = 0; i < sizeof S / sizeof S[0]; i++)
        if (!only || only == S[i].n)
            failures += run_set(S[i].n, S[i].alg, S[i].sha256, outdir);
    printf("%d failure(s)\n", failures);
    return failures ? 1 : 0;
}
