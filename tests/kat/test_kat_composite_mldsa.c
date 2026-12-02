/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Composite ML-DSA against RFC 10073 (published from
 * draft-ietf-lamps-pq-composite-sigs-19).
 *
 *   test_kat_composite_mldsa tests/kat/composite_mldsa_rfc10073.txt
 *
 * Vector source: RFC 10073 Appendix E,
 * https://www.rfc-editor.org/rfc/rfc10073.txt (SHA-256
 * f3c1a1e2499eec60c54a6334281b3341307214c41938230a65dbb711dafb43c0),
 * extracted by tests/kat/tools/composite_extract.py. Identical to
 * lamps-wg/draft-composite-sigs@f0627ab34acfe1aee0abce4bee91ed2b577eab76
 * src/testvectors.json, the copy the RFC cites as [TestVectors].
 *
 * Checked, for MLDSA44-Ed25519-SHA512, MLDSA44-ECDSA-P256-SHA256,
 * MLDSA65-Ed25519-SHA512 and MLDSA65-ECDSA-P256-SHA512:
 *
 *   1. Key generation from the private key's components (ML-DSA seed,
 *      Ed25519 key or ECDSA scalar) reproduces the published pk and the
 *      published sk byte for byte (including the ECPrivateKey DER).
 *   2. The published s (empty ctx) and sWithContext (the published ctx)
 *      verify through pqc_sig_verify / pqc_sig_verify_ctx.
 *   3. They do not verify with the other context, another message, a
 *      changed ML-DSA part, a changed traditional part, or a non-minimal
 *      DER re-encoding of the ECDSA part.
 *   4. Neither component verifies on its own over the raw message (the
 *      composite is not separable into a plain ML-DSA or Ed25519/ECDSA
 *      signature on m).
 *   5. Signing with the published sk gives signatures that verify under
 *      the published pk. ML-DSA and the RFC's ECDSA are randomised, but
 *      Ed25519 is deterministic: its part must equal the published one,
 *      which pins down the message representative M' exactly.
 *
 * Plus the two message-representative examples of Appendix D.
 *
 * Exits 77 if the vector file is missing.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pqc/pqc.h"
#include "core/sig/mldsa/mldsa.h"
#include "core/hybrid/ed25519.h"
#include "core/hybrid/ecdsa_p256.h"
#include "core/hybrid/std_hybrid.h"

static int failures;

static void check(int ok, const char *tc, const char *what)
{
    if (!ok) {
        failures++;
        printf("  FAIL  %s: %s\n", tc, what);
    }
}

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Hex (stops at whitespace) into a new buffer. */
static uint8_t *unhex(const char *s, size_t *len)
{
    size_t n = strcspn(s, " \r\n"), i;
    uint8_t *b;
    if (n % 2) return NULL;
    b = malloc(n / 2 ? n / 2 : 1);
    if (!b) return NULL;
    for (i = 0; i < n / 2; i++) {
        int hi = hexval(s[2 * i]), lo = hexval(s[2 * i + 1]);
        if (hi < 0 || lo < 0) { free(b); return NULL; }
        b[i] = (uint8_t)(hi << 4 | lo);
    }
    *len = n / 2;
    return b;
}

typedef struct {
    const char *tcid;
    const char *name;
    const pqc_composite_mldsa_params_t *params;
    const pqc_mldsa_params_t *mldsa;
    int ed25519;
} alg_t;

static const alg_t ALGS[] = {
    { "id-MLDSA44-Ed25519-SHA512", PQC_SIG_MLDSA44_ED25519_SHA512,
      &PQC_COMPOSITE_MLDSA44_ED25519_SHA512, &PQC_MLDSA_44, 1 },
    { "id-MLDSA44-ECDSA-P256-SHA256", PQC_SIG_MLDSA44_ECDSA_P256_SHA256,
      &PQC_COMPOSITE_MLDSA44_ECDSA_P256_SHA256, &PQC_MLDSA_44, 0 },
    { "id-MLDSA65-Ed25519-SHA512", PQC_SIG_MLDSA65_ED25519_SHA512,
      &PQC_COMPOSITE_MLDSA65_ED25519_SHA512, &PQC_MLDSA_65, 1 },
    { "id-MLDSA65-ECDSA-P256-SHA512", PQC_SIG_MLDSA65_ECDSA_P256_SHA512,
      &PQC_COMPOSITE_MLDSA65_ECDSA_P256_SHA512, &PQC_MLDSA_65, 0 },
};
#define NALGS (sizeof ALGS / sizeof ALGS[0])

typedef struct {
    uint8_t *pk, *sk, *s, *sc;
    size_t pk_len, sk_len, s_len, sc_len;
} tc_t;

/* Non-minimal DER: re-encode the ECDSA part with r given a redundant
 * leading zero byte. Returns the new composite length, 0 if not possible. */
static size_t bloat_ecdsa_der(uint8_t *out, const uint8_t *sig, size_t len,
                              size_t mldsa_len)
{
    const uint8_t *d = sig + mldsa_len;
    size_t dlen = len - mldsa_len, rlen;
    if (dlen < 8 || d[0] != 0x30 || d[2] != 0x02) return 0;
    rlen = d[3];
    memcpy(out, sig, mldsa_len);
    out[mldsa_len + 0] = 0x30;
    out[mldsa_len + 1] = (uint8_t)(d[1] + 1);
    out[mldsa_len + 2] = 0x02;
    out[mldsa_len + 3] = (uint8_t)(rlen + 1);
    out[mldsa_len + 4] = 0x00;
    memcpy(out + mldsa_len + 5, d + 4, dlen - 4);
    return len + 1;
}

static void run_tc(const alg_t *a, const tc_t *t,
                   const uint8_t *m, size_t mlen,
                   const uint8_t *ctx, size_t ctxlen)
{
    const char *tc = a->name;
    PQC_SIG *sig = pqc_sig_new(a->name);
    size_t mldsa_sig = a->mldsa->sig_bytes, mldsa_pk = a->mldsa->pk_bytes;
    size_t max_len, slen;
    uint8_t *pk = NULL, *sk = NULL, *buf = NULL, *other = NULL;
    uint8_t trad_sk[32];

    check(sig != NULL, tc, "pqc_sig_new");
    if (!sig) return;
    max_len = pqc_sig_max_signature_size(sig);

    check(pqc_sig_public_key_size(sig) == t->pk_len, tc, "public key size");
    check(pqc_sig_secret_key_size(sig) == t->sk_len, tc, "secret key size");
    check(t->s_len <= max_len && t->sc_len <= max_len, tc,
          "published signatures fit max_signature_size");

    pk = malloc(t->pk_len);
    sk = malloc(t->sk_len);
    buf = malloc(max_len + 1);
    other = malloc(max_len + 1);
    if (!pk || !sk || !buf || !other) { check(0, tc, "malloc"); goto out; }

    /* 1. Key generation from the components of the published sk. */
    if (a->ed25519)
        memcpy(trad_sk, t->sk + 32, 32);
    else
        memcpy(trad_sk, t->sk + 32 + 7, 32);   /* ECPrivateKey privateKey */
    check(pqc_composite_mldsa_keygen_derand(a->params, pk, sk, t->sk,
                                            trad_sk) == PQC_OK,
          tc, "keygen from the published components");
    check(memcmp(pk, t->pk, t->pk_len) == 0, tc, "pk matches the RFC");
    check(memcmp(sk, t->sk, t->sk_len) == 0, tc, "sk matches the RFC");

    /* 2. The published signatures verify. */
    check(pqc_sig_verify(sig, m, mlen, t->s, t->s_len, t->pk) == PQC_OK,
          tc, "s verifies (empty ctx)");
    check(pqc_sig_verify_ctx(sig, m, mlen, NULL, 0, t->s, t->s_len,
                             t->pk) == PQC_OK,
          tc, "s verifies through verify_ctx with an empty ctx");
    check(pqc_sig_verify_ctx(sig, m, mlen, ctx, ctxlen, t->sc, t->sc_len,
                             t->pk) == PQC_OK,
          tc, "sWithContext verifies");

    /* 3. ... and nothing else does. */
    check(pqc_sig_verify_ctx(sig, m, mlen, ctx, ctxlen, t->s, t->s_len,
                             t->pk) != PQC_OK, tc, "s rejected with ctx");
    check(pqc_sig_verify(sig, m, mlen, t->sc, t->sc_len, t->pk) != PQC_OK,
          tc, "sWithContext rejected without ctx");
    check(pqc_sig_verify(sig, m, mlen - 1, t->s, t->s_len, t->pk) != PQC_OK,
          tc, "s rejected for a shorter message");

    memcpy(buf, t->s, t->s_len);
    buf[mldsa_sig / 2] ^= 0x01;
    check(pqc_sig_verify(sig, m, mlen, buf, t->s_len, t->pk) != PQC_OK,
          tc, "changed ML-DSA part rejected");
    memcpy(buf, t->s, t->s_len);
    buf[t->s_len - 1] ^= 0x01;
    check(pqc_sig_verify(sig, m, mlen, buf, t->s_len, t->pk) != PQC_OK,
          tc, "changed traditional part rejected");
    check(pqc_sig_verify(sig, m, mlen, t->s, mldsa_sig, t->pk) != PQC_OK,
          tc, "ML-DSA part alone rejected");
    if (!a->ed25519) {
        size_t blen = bloat_ecdsa_der(buf, t->s, t->s_len, mldsa_sig);
        check(blen != 0, tc, "re-encode the ECDSA part");
        if (blen && blen <= max_len)
            check(pqc_sig_verify(sig, m, mlen, buf, blen, t->pk) != PQC_OK,
                  tc, "non-minimal DER for the ECDSA part rejected");
    }

    /* 4. Not separable: the components are not signatures on m. */
    check(pqc_mldsa_verify(a->mldsa, m, mlen, NULL, 0, t->s, mldsa_sig,
                           t->pk) != PQC_OK,
          tc, "ML-DSA part is not an ML-DSA signature on m");
    if (a->ed25519)
        check(ed25519_verify(m, mlen, t->s + mldsa_sig, t->pk + mldsa_pk) != 0,
              tc, "Ed25519 part is not an Ed25519 signature on m");

    /* 5. Signing with the published key. */
    slen = max_len;
    check(pqc_sig_sign(sig, buf, &slen, m, mlen, t->sk) == PQC_OK, tc,
          "sign (empty ctx)");
    check(pqc_sig_verify(sig, m, mlen, buf, slen, t->pk) == PQC_OK, tc,
          "own signature verifies under the published pk");
    if (a->ed25519) {
        check(slen == t->s_len &&
              memcmp(buf + mldsa_sig, t->s + mldsa_sig, 64) == 0, tc,
              "Ed25519 part equals the RFC's (same M')");
    }
    slen = max_len;
    check(pqc_sig_sign_ctx(sig, other, &slen, m, mlen, ctx, ctxlen,
                           t->sk) == PQC_OK, tc, "sign with ctx");
    check(pqc_sig_verify_ctx(sig, m, mlen, ctx, ctxlen, other, slen,
                             t->pk) == PQC_OK, tc,
          "own ctx signature verifies under the published pk");
    if (a->ed25519) {
        check(slen == t->sc_len &&
              memcmp(other + mldsa_sig, t->sc + mldsa_sig, 64) == 0, tc,
              "Ed25519 part of the ctx signature equals the RFC's");
    }

out:
    free(pk); free(sk); free(buf); free(other);
    pqc_sig_free(sig);
}

/* RFC 10073 Appendix D. */
static void run_message_rep(void)
{
    static const char *const want_noctx =
        "436f6d706f73697465416c676f726974686d5369676e6174757265733230323"
        "5434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132"
        "000f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f2"
        "02f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533";
    static const char *const want_ctx =
        "436f6d706f73697465416c676f726974686d5369676e6174757265733230323"
        "5434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132"
        "0808130612051626230f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c"
        "3523a20974f9a3f202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d85"
        "4c342f903533";
    static const uint8_t m[10] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9 };
    static const uint8_t ctx[8] = {
        0x08, 0x13, 0x06, 0x12, 0x05, 0x16, 0x26, 0x23
    };
    uint8_t out[PQC_COMPOSITE_MAX_MPRIME_BYTES], *want;
    size_t outlen = 0, wlen = 0;

    want = unhex(want_noctx, &wlen);
    check(want && pqc_composite_mldsa_message_rep(
                      &PQC_COMPOSITE_MLDSA65_ECDSA_P256_SHA512, out, &outlen,
                      m, sizeof m, NULL, 0) == PQC_OK &&
          outlen == wlen && memcmp(out, want, wlen) == 0,
          "Appendix D", "M' for MLDSA65-ECDSA-P256-SHA512, no ctx");
    free(want);

    want = unhex(want_ctx, &wlen);
    check(want && pqc_composite_mldsa_message_rep(
                      &PQC_COMPOSITE_MLDSA65_ECDSA_P256_SHA512, out, &outlen,
                      m, sizeof m, ctx, sizeof ctx) == PQC_OK &&
          outlen == wlen && memcmp(out, want, wlen) == 0,
          "Appendix D", "M' for MLDSA65-ECDSA-P256-SHA512, with ctx");
    free(want);
}

int main(int argc, char **argv)
{
    static char line[16384];
    uint8_t *m = NULL, *ctx = NULL;
    size_t mlen = 0, ctxlen = 0, i;
    const alg_t *cur = NULL;
    tc_t t;
    int seen[NALGS] = { 0 }, done = 0;
    FILE *f;

    if (argc < 2) {
        fprintf(stderr, "usage: %s composite_mldsa_rfc10073.txt\n", argv[0]);
        return 2;
    }
    f = fopen(argv[1], "r");
    if (!f) {
        printf("SKIP: %s not found\n", argv[1]);
        return 77;
    }
    pqc_init();
    printf("Composite ML-DSA (RFC 10073) known-answer tests\n");
    run_message_rep();

    memset(&t, 0, sizeof t);
    while (fgets(line, sizeof line, f)) {
        char *val = strchr(line, ' ');
        if (line[0] == '#' || !val) continue;
        *val++ = '\0';
        if (strcmp(line, "m") == 0) {
            m = unhex(val, &mlen);
        } else if (strcmp(line, "ctx") == 0) {
            ctx = unhex(val, &ctxlen);
        } else if (strcmp(line, "tcId") == 0) {
            val[strcspn(val, "\r\n")] = '\0';
            cur = NULL;
            for (i = 0; i < NALGS; i++)
                if (strcmp(val, ALGS[i].tcid) == 0) { cur = &ALGS[i]; seen[i] = 1; }
            if (!cur) check(0, val, "unknown tcId");
        } else if (strcmp(line, "pk") == 0) {
            t.pk = unhex(val, &t.pk_len);
        } else if (strcmp(line, "sk") == 0) {
            t.sk = unhex(val, &t.sk_len);
        } else if (strcmp(line, "s") == 0) {
            t.s = unhex(val, &t.s_len);
        } else if (strcmp(line, "sWithContext") == 0) {
            t.sc = unhex(val, &t.sc_len);
            if (cur && m && ctx && t.pk && t.sk && t.s && t.sc) {
                run_tc(cur, &t, m, mlen, ctx, ctxlen);
                done++;
            } else {
                check(0, cur ? cur->tcid : "?", "incomplete test case");
            }
            free(t.pk); free(t.sk); free(t.s); free(t.sc);
            memset(&t, 0, sizeof t);
        }
    }
    fclose(f);

    for (i = 0; i < NALGS; i++)
        check(seen[i], ALGS[i].tcid, "test case present in the file");

    printf("%d test cases, %s\n", done, failures ? "FAILED" : "all passed");
    free(m); free(ctx);
    pqc_cleanup();
    return failures ? 1 : 0;
}
