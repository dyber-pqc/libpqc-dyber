/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * FN-DSA key generation, signing and verification, for both parameter
 * sets, plus the encoding rules the official KATs do not exercise:
 *
 *   - key and signature sizes and header bytes (0x00 + logn for the
 *     public key, 0x50 + logn for the secret key, 0x30 + logn for the
 *     signature);
 *   - verification rejects a signature with a wrong header byte, trailing
 *     data, or one under another key, and a public key with a
 *     coefficient >= q;
 *   - signing rejects a secret key with a wrong header byte.
 *
 * Fast enough to run under every sanitizer. tests/kat/test_kat_fndsa.c
 * checks the output against the official Falcon round 3 KATs.
 *
 *   exit 0   everything passed
 *   exit 1   a check failed
 *   exit 77  FN-DSA is not in this build
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "pqc/pqc.h"

static int failures;

static void check(int ok, const char *name, const char *what)
{
    printf("%s: %s %s\n", ok ? "PASS" : "FAIL", name, what);
    if (!ok) failures++;
}

static int run(const char *name, unsigned logn, size_t pk_size,
               size_t sk_size, size_t sig_max)
{
    static const uint8_t msg[] = "FN-DSA round-trip";
    PQC_SIG *sig = pqc_sig_new(name);
    uint8_t *pk, *pk2, *sk, *sk2, *s, *s2;
    size_t s_len = 0, s2_len = 0;
    pqc_status_t rc;

    if (!sig) {
        printf("%s: not in this build\n", name);
        return 0;
    }
    check(pqc_sig_public_key_size(sig) == pk_size &&
          pqc_sig_secret_key_size(sig) == sk_size &&
          pqc_sig_max_signature_size(sig) == sig_max, name,
          "key and maximum signature sizes");

    pk = malloc(pk_size); pk2 = malloc(pk_size);
    sk = malloc(sk_size); sk2 = malloc(sk_size);
    s = malloc(sig_max + 1); s2 = malloc(sig_max + 1);
    if (!pk || !pk2 || !sk || !sk2 || !s || !s2) {
        check(0, name, "allocation");
        goto out;
    }

    rc = pqc_sig_keygen(sig, pk, sk);
    check(rc == PQC_OK, name, "key generation");
    if (rc != PQC_OK) goto out;
    check(pk[0] == logn && sk[0] == 0x50 + logn, name, "key header bytes");

    rc = pqc_sig_sign(sig, s, &s_len, msg, sizeof msg, sk);
    check(rc == PQC_OK && s_len > 41 && s_len <= sig_max &&
          s[0] == 0x30 + logn, name, "signing, signature size and header");
    if (rc != PQC_OK) goto out;
    check(pqc_sig_verify(sig, msg, sizeof msg, s, s_len, pk) == PQC_OK,
          name, "signature verifies");

    /* Signing is randomised: a second signature differs and verifies. */
    rc = pqc_sig_sign(sig, s2, &s2_len, msg, sizeof msg, sk);
    check(rc == PQC_OK && (s2_len != s_len || memcmp(s, s2, s_len) != 0) &&
          pqc_sig_verify(sig, msg, sizeof msg, s2, s2_len, pk) == PQC_OK,
          name, "second signature differs and verifies");

    s[0] ^= 0x10;   /* 0x20 + logn: the NIST signed-message header */
    check(pqc_sig_verify(sig, msg, sizeof msg, s, s_len, pk) != PQC_OK,
          name, "wrong signature header rejected");
    s[0] ^= 0x10;
    s[s_len / 2] ^= 1;
    check(pqc_sig_verify(sig, msg, sizeof msg, s, s_len, pk) != PQC_OK,
          name, "modified signature rejected");
    s[s_len / 2] ^= 1;
    if (s_len < sig_max) {
        s[s_len] = 0;
        check(pqc_sig_verify(sig, msg, sizeof msg, s, s_len + 1, pk) != PQC_OK,
              name, "signature with a trailing zero byte rejected");
    }
    check(pqc_sig_verify(sig, msg, sizeof msg, s, 41, pk) != PQC_OK,
          name, "signature without s2 rejected");

    rc = pqc_sig_keygen(sig, pk2, sk2);
    check(rc == PQC_OK &&
          pqc_sig_verify(sig, msg, sizeof msg, s, s_len, pk2) != PQC_OK,
          name, "signature rejected under another key");

    /* h[0] = 0x3FFF >= q = 12289: the 14-bit encoding is not canonical. */
    memcpy(pk2, pk, pk_size);
    pk2[1] = 0xFF;
    pk2[2] |= 0xFC;
    check(pqc_sig_verify(sig, msg, sizeof msg, s, s_len, pk2) != PQC_OK,
          name, "public key coefficient >= q rejected");
    pk2[0] = pk[0] ^ 0x01;
    memcpy(pk2 + 1, pk + 1, pk_size - 1);
    check(pqc_sig_verify(sig, msg, sizeof msg, s, s_len, pk2) != PQC_OK,
          name, "wrong public key header rejected");

    memcpy(sk2, sk, sk_size);
    sk2[0] ^= 0x01;
    check(pqc_sig_sign(sig, s2, &s2_len, msg, sizeof msg, sk2) ==
              PQC_ERROR_INVALID_KEY,
          name, "wrong secret key header rejected");

out:
    free(pk); free(pk2); free(sk); free(sk2); free(s); free(s2);
    pqc_sig_free(sig);
    return 1;
}

int main(void)
{
    int present = 0;

    if (pqc_init() != PQC_OK) {
        printf("FAIL: pqc_init\n");
        return 1;
    }
    present += run("FN-DSA-512", 9, 897, 1281, 752);
    present += run("FN-DSA-1024", 10, 1793, 2305, 1462);
    pqc_cleanup();
    if (!present) {
        printf("FN-DSA not in this build\n");
        return 77;
    }
    return failures ? 1 : 0;
}
