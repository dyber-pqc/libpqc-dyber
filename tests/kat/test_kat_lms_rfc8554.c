/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * LMS verification against the RFC 8554 Appendix F test cases.
 *
 * Usage: test_kat_lms_rfc8554 <tests/kat/lms_rfc8554.txt>
 *
 * Both test cases are two-level HSS: the top tree signs the second tree's
 * LMS public key, and the second tree signs the message. Each level is an
 * ordinary RFC 8554 LMS signature, so each can be checked on its own:
 *
 *   Test Case 1, both levels  LMS_SHA256_M32_H5  / LMOTS_SHA256_N32_W8
 *   Test Case 2, top level    LMS_SHA256_M32_H10 / LMOTS_SHA256_N32_W4
 *   Test Case 2, second level LMS_SHA256_M32_H5  / LMOTS_SHA256_N32_W8
 *
 * H5 is not a registered parameter set, so the H5 levels go through
 * lms_verify_impl() with h = 5. They must verify, and must stop verifying
 * when the message or signature changes. The Test Case 2 top level is a
 * valid signature with LM-OTS W4, which this library does not implement:
 * LMS-SHA256-H10 must reject it rather than read it as a W8 signature.
 *
 * Test Case 2 also gives the second tree's SEED and I, generated with the
 * key derivation of RFC 8554 Appendix A, which this library uses. Key
 * generation and signing are checked against them through the internal
 * height-5 path: hss_compute_root() must reproduce the second tree's
 * public key (the one embedded in the HSS signature), and
 * lms_sign_stateful_impl() at leaf q = 4 must reproduce the second tree's
 * signature of the message byte for byte (the LM-OTS randomizer C is
 * derived from SEED as in the RFC's reference code; see lmots.c).
 *
 * Exits 77 (skipped) if the vector file is missing.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "pqc/pqc.h"
#include "core/sig/lms/lms.h"

#define LMS_PK_LEN 56

static int failures;

static void check(int ok, const char *what)
{
    printf("  %s: %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok)
        failures++;
}

/* ---- vector file -------------------------------------------------- */

typedef struct {
    uint8_t *data;
    size_t len;
} blob_t;

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Finds "key = hex" in the file and decodes it. */
static int load(const char *path, const char *key, blob_t *out)
{
    FILE *f = fopen(path, "r");
    static char line[16384];
    size_t klen = strlen(key);
    int found = 0;

    if (!f)
        return -1;
    while (fgets(line, sizeof(line), f)) {
        if (line[0] == '#' || strncmp(line, key, klen) != 0)
            continue;
        const char *p = line + klen;
        while (*p == ' ' || *p == '=') p++;
        size_t n = strcspn(p, "\r\n");
        if (n % 2) break;
        out->len = n / 2;
        out->data = malloc(out->len ? out->len : 1);
        if (!out->data) break;
        found = 1;
        for (size_t i = 0; i < out->len; i++) {
            int hi = hexval(p[2 * i]), lo = hexval(p[2 * i + 1]);
            if (hi < 0 || lo < 0) { found = 0; break; }
            out->data[i] = (uint8_t)(hi << 4 | lo);
        }
        break;
    }
    fclose(f);
    return found ? 0 : -1;
}

/* ---- HSS parsing (RFC 8554 Section 6) ------------------------------ */

static uint32_t be32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 |
           (uint32_t)p[2] << 8 | p[3];
}

/* Length of the LMS signature at sig, from its own typecodes; 0 if unknown. */
static size_t lms_sig_len(const uint8_t *sig, size_t avail)
{
    static const uint32_t ots_p[5] = { 0, 265, 133, 67, 34 }; /* W1..W8 */
    static const uint32_t lms_h[10] = { 0, 0, 0, 0, 0, 5, 10, 15, 20, 25 };

    if (avail < 8) return 0;
    uint32_t ots = be32(sig + 4);
    if (ots < 1 || ots > 4) return 0;
    size_t typepos = 8 + 32 + (size_t)ots_p[ots] * 32;
    if (avail < typepos + 4) return 0;
    uint32_t lms = be32(sig + typepos);
    if (lms < 5 || lms > 9) return 0;
    size_t len = typepos + 4 + (size_t)lms_h[lms] * 32;
    return len <= avail ? len : 0;
}

typedef struct {
    const uint8_t *top_pk;  /* LMS public key of the top tree */
    const uint8_t *sig0;    /* top tree's signature of pub1 */
    size_t sig0_len;
    const uint8_t *pub1;    /* LMS public key of the second tree */
    const uint8_t *sig1;    /* second tree's signature of the message */
    size_t sig1_len;
} hss_t;

static int parse_hss(const blob_t *pk, const blob_t *sig, hss_t *h)
{
    if (pk->len != 4 + LMS_PK_LEN || be32(pk->data) != 2) return -1;
    if (sig->len < 4 || be32(sig->data) != 1) return -1;
    h->top_pk = pk->data + 4;
    size_t pos = 4;
    h->sig0 = sig->data + pos;
    h->sig0_len = lms_sig_len(h->sig0, sig->len - pos);
    if (!h->sig0_len) return -1;
    pos += h->sig0_len;
    if (sig->len - pos < LMS_PK_LEN) return -1;
    h->pub1 = sig->data + pos;
    pos += LMS_PK_LEN;
    h->sig1 = sig->data + pos;
    h->sig1_len = lms_sig_len(h->sig1, sig->len - pos);
    if (!h->sig1_len || pos + h->sig1_len != sig->len) return -1;
    return 0;
}

static int h5_ok(const uint8_t *msg, size_t msglen,
                 const uint8_t *sig, size_t siglen, const uint8_t *pk)
{
    return lms_verify_impl(msg, msglen, sig, siglen, pk, 5,
                           PQC_LMS_SHA256_M32_H5) == PQC_OK;
}

/* ---- test cases ---------------------------------------------------- */

static void test_case_1(const char *path, const PQC_SIG *h10)
{
    blob_t pk = {0}, msg = {0}, sig = {0};
    hss_t h;

    printf("Test Case 1 (H5/W8 at both levels)\n");
    if (load(path, "tc1_public_key", &pk) || load(path, "tc1_message", &msg) ||
        load(path, "tc1_signature", &sig) || parse_hss(&pk, &sig, &h)) {
        check(0, "parse Test Case 1");
        goto out;
    }

    check(h5_ok(h.pub1, LMS_PK_LEN, h.sig0, h.sig0_len, h.top_pk),
          "top tree's signature of the second tree's key verifies");
    check(h5_ok(msg.data, msg.len, h.sig1, h.sig1_len, h.pub1),
          "second tree's signature of the message verifies");

    msg.data[msg.len - 1] ^= 0x01;
    check(!h5_ok(msg.data, msg.len, h.sig1, h.sig1_len, h.pub1),
          "rejected after the message's last byte changes");
    msg.data[msg.len - 1] ^= 0x01;

    uint8_t *s = malloc(h.sig1_len);
    if (s) {
        memcpy(s, h.sig1, h.sig1_len);
        s[h.sig1_len / 2] ^= 0x01;
        check(!h5_ok(msg.data, msg.len, s, h.sig1_len, h.pub1),
              "rejected after a signature byte changes");
        free(s);
    }

    check(!h5_ok(msg.data, msg.len, h.sig1, h.sig1_len, h.top_pk),
          "rejected under the other tree's public key");

    if (h10)
        check(pqc_sig_verify(h10, msg.data, msg.len, h.sig1, h.sig1_len,
                             h.pub1) != PQC_OK,
              "LMS-SHA256-H10 rejects the H5 key and signature");
out:
    free(pk.data); free(msg.data); free(sig.data);
}

static void test_case_2(const char *path, const PQC_SIG *h10)
{
    blob_t pk = {0}, msg = {0}, sig = {0};
    hss_t h;

    printf("Test Case 2 (H10/W4 top level, H5/W8 second level)\n");
    if (load(path, "tc2_public_key", &pk) || load(path, "tc2_message", &msg) ||
        load(path, "tc2_signature", &sig) || parse_hss(&pk, &sig, &h)) {
        check(0, "parse Test Case 2");
        goto out;
    }

    check(h5_ok(msg.data, msg.len, h.sig1, h.sig1_len, h.pub1),
          "second tree's signature of the message verifies");

    /* Key generation and signing from the second tree's SEED and I. */
    {
        blob_t seed = {0}, I = {0};
        uint8_t root[32], sk[64], *s = NULL;
        size_t slen = 0;
        uint32_t q;

        if (load(path, "tc2_level2_seed", &seed) || seed.len != 32 ||
            load(path, "tc2_level2_i", &I) || I.len != 16) {
            check(0, "load Test Case 2 second-level SEED and I");
            free(seed.data); free(I.data);
            goto out;
        }

        check(memcmp(h.pub1 + 8, I.data, 16) == 0 &&
              be32(h.pub1) == PQC_LMS_SHA256_M32_H5 &&
              be32(h.pub1 + 4) == PQC_LMOTS_SHA256_N32_W8,
              "second tree's public key is H5/W8 with the listed I");
        check(hss_compute_root(root, I.data, seed.data, 5) == 0 &&
              memcmp(root, h.pub1 + 24, 32) == 0,
              "key generation from SEED and I reproduces the second "
              "tree's public key (RFC 8554 Appendix A)");

        /* sk: I || SEED || q || LMS type || LM-OTS type || h (lms.c) */
        q = be32(h.sig1);
        memcpy(sk, I.data, 16);
        memcpy(sk + 16, seed.data, 32);
        sk[48] = (uint8_t)(q >> 24); sk[49] = (uint8_t)(q >> 16);
        sk[50] = (uint8_t)(q >> 8);  sk[51] = (uint8_t)q;
        memcpy(sk + 52, "\x00\x00\x00\x05\x00\x00\x00\x04\x00\x00\x00\x05", 12);
        s = malloc(h.sig1_len);
        check(q == 4 && s != NULL &&
              lms_sign_stateful_impl(s, &slen, msg.data, msg.len, sk, 5,
                                     PQC_LMS_SHA256_M32_H5) == PQC_OK &&
              slen == h.sig1_len && memcmp(s, h.sig1, slen) == 0,
              "signing at leaf 4 reproduces the second tree's signature");
        check(be32(sk + 48) == q + 1, "signing advanced q in the secret key");
        free(s); free(seed.data); free(I.data);
    }

    if (h10)
        check(pqc_sig_verify(h10, h.pub1, LMS_PK_LEN, h.sig0, h.sig0_len,
                             h.top_pk) != PQC_OK,
              "LMS-SHA256-H10 rejects the valid H10/W4 signature "
              "(LM-OTS W4 is not implemented)");
    check(lms_verify_impl(h.pub1, LMS_PK_LEN, h.sig0, h.sig0_len, h.top_pk,
                          10, PQC_LMS_SHA256_M32_H10) != PQC_OK,
          "H10 verification rejects the W4 public key");
out:
    free(pk.data); free(msg.data); free(sig.data);
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s lms_rfc8554.txt\n", argv[0]);
        return 2;
    }
    FILE *f = fopen(argv[1], "r");
    if (!f) {
        printf("SKIP: %s not found\n", argv[1]);
        return 77;
    }
    fclose(f);

    pqc_init();
    PQC_SIG *h10 = pqc_sig_new("LMS-SHA256-H10");
    if (!h10)
        printf("  (LMS-SHA256-H10 not built; its checks are skipped)\n");

    test_case_1(argv[1], h10);
    test_case_2(argv[1], h10);

    pqc_sig_free(h10);
    pqc_cleanup();
    printf("\n%s: %d failure(s)\n", failures ? "FAIL" : "PASS", failures);
    return failures ? 1 : 0;
}
