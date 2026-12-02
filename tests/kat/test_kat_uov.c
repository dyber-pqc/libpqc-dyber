/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * UOV known-answer test against the official round-2 KATs.
 *
 * For each parameter set this regenerates the complete response file --
 * 100 vectors of seed, msg, pk, sk, sm from NIST's AES-256 CTR DRBG, as
 * PQCgenKAT_sign.c does -- and compares its SHA-256 with that of the
 * official file (classic variant):
 *
 *   KAT/Is/PQCsignKAT_348704.rsp    (UOV-Is,   uov-Is)
 *   KAT/III/PQCsignKAT_1044320.rsp  (UOV-IIIs, uov-III)
 *   KAT/V/PQCsignKAT_2436704.rsp    (UOV-Vs,   uov-V)
 *
 * from the "round2" release of https://github.com/pqov/pqov (tag round2,
 * commit 49dc53c09717; uov-round2-{Is,III,V}-KAT.tar.xz). The hashes are
 * those listed in the repository's SHA256SUMS. The files are 150 MB to
 * 1 GB, so the regenerated text is hashed as it is produced and only the
 * hashes are kept here. Every signature is also verified, and must be
 * rejected after a one-bit change to the message or the signature.
 *
 *   test_kat_uov [SET] [OUTDIR]
 *
 * SET (Is, III or V) limits the run to one parameter set; OUTDIR writes
 * the regenerated files there, to diff against the official ones.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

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

/* The response file, hashed (and optionally written) as it is produced. */
typedef struct {
    pqc_sha256_ctx sha;
    FILE *f;
    char buf[1 << 16];
    size_t len;
} sink_t;

static void flush_(sink_t *s)
{
    pqc_sha256_update(&s->sha, (const uint8_t *)s->buf, s->len);
    if (s->f) fwrite(s->buf, 1, s->len, s->f);
    s->len = 0;
}

static void put(sink_t *s, const char *p, size_t n)
{
    while (n > 0) {
        size_t take = sizeof s->buf - s->len;
        if (take > n) take = n;
        memcpy(s->buf + s->len, p, take);
        s->len += take;
        p += take;
        n -= take;
        if (s->len == sizeof s->buf) flush_(s);
    }
}

static void puts_(sink_t *s, const char *p) { put(s, p, strlen(p)); }

static void put_num(sink_t *s, const char *label, size_t v)
{
    char line[64];
    snprintf(line, sizeof line, "%s = %llu\n", label, (unsigned long long)v);
    puts_(s, line);
}

static void put_hex(sink_t *s, const char *label, const uint8_t *v, size_t n)
{
    static const char hx[] = "0123456789ABCDEF";
    char two[2];
    size_t i;
    puts_(s, label);
    puts_(s, " = ");
    for (i = 0; i < n; i++) {
        two[0] = hx[v[i] >> 4];
        two[1] = hx[v[i] & 15];
        put(s, two, 2);
    }
    puts_(s, "\n");
}

static int run_set(const char *set, const char *alg, const char *header,
                   const char *expect_hex, const char *outdir)
{
    PQC_SIG *sig = pqc_sig_new(alg);
    uint8_t entropy[48], digest[32];
    uint8_t (*seeds)[48] = NULL;
    uint8_t *msgs = NULL, *pk = NULL, *sk = NULL, *s = NULL;
    size_t pkl, skl, sigl, off;
    sink_t *out = NULL;
    char got_hex[65];
    int i, bad_verify = 0, bad_reject = 0, rc = 1;
    clock_t t0 = clock();

    if (!sig) {
        printf("  SKIP  %s (not in this build)\n", alg);
        return 0;
    }
    pkl = pqc_sig_public_key_size(sig);
    skl = pqc_sig_secret_key_size(sig);
    sigl = pqc_sig_max_signature_size(sig);
    seeds = malloc(KAT_COUNT * sizeof *seeds);
    /* Message i is 33 * (i + 1) bytes: 33 * 5050 in all. */
    msgs = malloc(33 * (KAT_COUNT * (KAT_COUNT + 1) / 2));
    pk = malloc(pkl);
    sk = malloc(skl);
    s = malloc(sigl);
    out = calloc(1, sizeof *out);
    if (!seeds || !msgs || !pk || !sk || !s || !out) {
        printf("  FAIL  %s: out of memory\n", alg);
        goto done;
    }

    /* PQCgenKAT_sign: master DRBG on 0..47 gives each count's seed, then
     * its message. */
    for (i = 0; i < 48; i++) entropy[i] = (uint8_t)i;
    nist_drbg_init(&drbg, entropy);
    for (i = 0, off = 0; i < KAT_COUNT; i++) {
        nist_drbg_randombytes(&drbg, seeds[i], 48);
        nist_drbg_randombytes(&drbg, msgs + off, 33 * (size_t)(i + 1));
        off += 33 * (size_t)(i + 1);
    }

    pqc_sha256_init(&out->sha);
    if (outdir) {
        char path[512];
        snprintf(path, sizeof path, "%s/uov-%s-PQCsignKAT_%llu.rsp", outdir,
                 set, (unsigned long long)skl);
        out->f = fopen(path, "wb");
    }
    puts_(out, "# ");
    puts_(out, header);
    puts_(out, "\n\n");

    pqc_set_rng(kat_rng, NULL);
    for (i = 0, off = 0; i < KAT_COUNT; i++) {
        size_t mlen = 33 * (size_t)(i + 1), slen = 0;
        const uint8_t *m = msgs + off;
        off += mlen;

        put_num(out, "count", (size_t)i);
        put_hex(out, "seed", seeds[i], 48);
        put_num(out, "mlen", mlen);
        put_hex(out, "msg", m, mlen);
        nist_drbg_init(&drbg, seeds[i]);
        if (pqc_sig_keygen(sig, pk, sk) != PQC_OK ||
            pqc_sig_sign(sig, s, &slen, m, mlen, sk) != PQC_OK ||
            slen != sigl) {
            printf("  FAIL  %s count %d: keygen/sign error\n", alg, i);
            pqc_set_rng(NULL, NULL);
            goto done;
        }
        put_hex(out, "pk", pk, pkl);
        put_hex(out, "sk", sk, skl);
        put_num(out, "smlen", mlen + slen);
        /* sm = m || signature */
        puts_(out, "sm = ");
        {
            sink_t *o = out;
            static const char hx[] = "0123456789ABCDEF";
            char two[2];
            size_t j;
            for (j = 0; j < mlen + slen; j++) {
                uint8_t b = j < mlen ? m[j] : s[j - mlen];
                two[0] = hx[b >> 4];
                two[1] = hx[b & 15];
                put(o, two, 2);
            }
        }
        puts_(out, "\n\n");

        if (pqc_sig_verify(sig, m, mlen, s, slen, pk) != PQC_OK)
            bad_verify++;
        /* One bit changed in the message, then in the signature (w, salt). */
        {
            uint8_t *mm = malloc(mlen);
            if (!mm) { bad_reject++; continue; }
            memcpy(mm, m, mlen);
            mm[i % mlen] ^= 0x01;
            if (pqc_sig_verify(sig, mm, mlen, s, slen, pk) == PQC_OK)
                bad_reject++;
            free(mm);
            s[i % slen] ^= 0x10;
            if (pqc_sig_verify(sig, m, mlen, s, slen, pk) == PQC_OK)
                bad_reject++;
            s[i % slen] ^= 0x10;
            s[slen - 1] ^= 0x80;
            if (pqc_sig_verify(sig, m, mlen, s, slen, pk) == PQC_OK)
                bad_reject++;
            s[slen - 1] ^= 0x80;
        }
    }
    pqc_set_rng(NULL, NULL);
    flush_(out);
    if (out->f) fclose(out->f);
    out->f = NULL;

    pqc_sha256_final(&out->sha, digest);
    for (i = 0; i < 32; i++)
        snprintf(got_hex + 2 * i, 3, "%02x", digest[i]);

    printf("  %s  %s: regenerated KAT/%s/PQCsignKAT_%llu.rsp, sha256 %s"
           " (%.1f s)\n",
           strcmp(got_hex, expect_hex) == 0 ? "PASS" : "FAIL", alg, set,
           (unsigned long long)skl, got_hex,
           (double)(clock() - t0) / CLOCKS_PER_SEC);
    printf("  %s  %s: %d/%d signatures verify\n",
           bad_verify ? "FAIL" : "PASS", alg, KAT_COUNT - bad_verify,
           KAT_COUNT);
    printf("  %s  %s: modified messages and signatures are rejected\n",
           bad_reject ? "FAIL" : "PASS", alg);
    if (bad_reject)
        printf("        (%d accepted)\n", bad_reject);
    rc = (strcmp(got_hex, expect_hex) != 0) + (bad_verify != 0) +
         (bad_reject != 0);

done:
    if (out && out->f) fclose(out->f);
    free(out); free(seeds); free(msgs); free(pk); free(sk); free(s);
    pqc_sig_free(sig);
    return rc;
}

int main(int argc, char **argv)
{
    static const struct {
        const char *set, *alg, *header, *sha256;
    } L[] = {
        { "Is", "UOV-Is", "OV(16,160,64)-classic",
          "009a5a002c1e385055e596cb1d2a5100718770378255a15fa08884f6cb84e00d" },
        { "III", "UOV-IIIs", "OV(256,184,72)-classic",
          "57c1b74c269a6b21d4b97baa1767b001c731a504a8232e0d503de31418f94bc9" },
        { "V", "UOV-Vs", "OV(256,244,96)-classic",
          "3b7fd1ed22adead19ba529da4bf4857cbc68997f0564a79239f8b19416ed4a43" },
    };
    const char *only = argc > 1 ? argv[1] : NULL;
    const char *outdir = argc > 2 ? argv[2] : NULL;
    int failures = 0;
    size_t i;

    printf("UOV known-answer tests (official round-2 KATs, classic)\n");
    if (pqc_init() != PQC_OK) return 2;
    if (nist_aes256_selftest() != 0) {
        printf("  FAIL  AES-256 does not match FIPS 197 C.3\n");
        return 1;
    }
    printf("  PASS  AES-256 (FIPS 197 C.3) for the NIST DRBG\n");
    for (i = 0; i < sizeof L / sizeof L[0]; i++)
        if (!only || strcmp(only, L[i].set) == 0)
            failures += run_set(L[i].set, L[i].alg, L[i].header, L[i].sha256,
                                outdir);
    printf("%d failure(s)\n", failures);
    return failures ? 1 : 0;
}
