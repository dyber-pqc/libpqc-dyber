/*
 * libpqc-dyber - Post-Quantum Cryptography Library
 * Copyright (c) 2024-2026 Dyber, Inc.
 * SPDX-License-Identifier: Apache-2.0 OR MIT
 *
 * Minimal command-line front end to the public KEM and key-encoding API,
 * used by the scripts in tests/interop to exchange keys, ciphertexts and
 * shared secrets with independent implementations (OpenSSL, Go, liboqs).
 * Not installed.
 *
 * Keys as DER (SubjectPublicKeyInfo / PKCS#8, include/pqc/encoding.h):
 *   pqc_kem_tool keygen ALG FORMAT SPKI_OUT PKCS8_OUT [SEED_OUT]
 *   pqc_kem_tool encaps SPKI_IN CT_OUT SS_OUT
 *   pqc_kem_tool decaps PKCS8_IN CT_IN SS_OUT
 *   pqc_kem_tool info   PKCS8_IN          prints "ALG FORMAT"
 *   pqc_kem_tool reencode PKCS8_IN FORMAT PKCS8_OUT
 *
 * Raw keys (FIPS 203 byte strings):
 *   pqc_kem_tool seedkeys ALG SEED_IN PK_OUT SK_OUT
 *   pqc_kem_tool encaps-raw ALG PK_IN CT_OUT SS_OUT
 *   pqc_kem_tool decaps-raw ALG SK_IN CT_IN SS_OUT
 *
 * FORMAT is seed, expanded or both. Exit 0 on success, 1 if the operation
 * failed (a key or ciphertext rejected), 2 on usage or I/O error, 3 if the
 * algorithm is not in this build.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pqc/pqc.h"
#include "interop_io.h"

static PQC_KEM *open_kem(const char *alg)
{
    PQC_KEM *kem = pqc_kem_new(alg);
    if (!kem)
        fprintf(stderr, "algorithm not available in this build: %s\n", alg);
    return kem;
}

/* Decode a PKCS#8 file into an expanded key; returns the algorithm. */
static const char *load_pkcs8(const char *path, unsigned char **sk,
                              size_t *sk_len, unsigned char *seed,
                              size_t *seed_len, pqc_privkey_format_t *fmt,
                              pqc_status_t *st)
{
    size_t dl;
    unsigned char *der = read_file(path, &dl);
    const char *alg = NULL;

    *sk = NULL;
    if (!der) { *st = PQC_ERROR; return NULL; }
    *sk_len = 0;
    *st = pqc_pkcs8_decode(der, dl, &alg, fmt, NULL, seed_len, NULL, sk_len,
                           NULL, NULL);
    if (*st == PQC_OK) {
        *sk = (unsigned char *)malloc(*sk_len);
        *st = pqc_pkcs8_decode(der, dl, &alg, fmt, seed, seed_len,
                               *sk, sk_len, NULL, NULL);
    }
    free(der);
    return *st == PQC_OK ? alg : NULL;
}

int main(int argc, char **argv)
{
    const char *cmd = argc > 1 ? argv[1] : "";
    PQC_KEM *kem = NULL;
    unsigned char *a = NULL, *b = NULL, *c = NULL, *d = NULL;
    size_t al = 0, bl = 0;
    int rc = 2;
    pqc_status_t st = PQC_OK;

    if (pqc_init() != PQC_OK) return 2;

    if (strcmp(cmd, "keygen") == 0 && (argc == 6 || argc == 7)) {
        pqc_privkey_format_t fmt = parse_format(argv[3]);
        unsigned char seed[64];
        size_t sl;
        if (!fmt) goto usage;
        if (!(kem = open_kem(argv[2]))) return 3;
        sl = pqc_kem_seed_size(kem);
        a = malloc(pqc_kem_public_key_size(kem));
        b = malloc(pqc_kem_secret_key_size(kem));
        if (!a || !b || sl == 0 || sl > sizeof seed ||
            pqc_randombytes(seed, sl) != PQC_OK ||
            (st = pqc_kem_keygen_from_seed(kem, a, b, seed, sl)) != PQC_OK) {
            rc = 1;
        } else if (write_der_keys(argv[2], fmt, seed, sl,
                                  a, pqc_kem_public_key_size(kem),
                                  b, pqc_kem_secret_key_size(kem),
                                  argv[4], argv[5]) == 0 &&
                   (argc == 6 || write_file(argv[6], seed, sl) == 0)) {
            rc = 0;
        }
    } else if (strcmp(cmd, "encaps") == 0 && argc == 5) {
        const char *alg = NULL;
        unsigned char *der = read_file(argv[2], &al);
        if (!der) goto usage;
        st = pqc_spki_decode(der, al, &alg, NULL, &bl);
        if (st == PQC_OK) {
            a = malloc(bl);
            st = pqc_spki_decode(der, al, &alg, a, &bl);
        }
        free(der);
        if (st != PQC_OK) {
            rc = 1;
        } else if (!(kem = open_kem(alg))) {
            rc = 3;
        } else {
            c = malloc(pqc_kem_ciphertext_size(kem));
            d = malloc(pqc_kem_shared_secret_size(kem));
            st = pqc_kem_encaps(kem, c, d, a);
            rc = st != PQC_OK ? 1 :
                 (write_file(argv[3], c, pqc_kem_ciphertext_size(kem)) == 0 &&
                  write_file(argv[4], d, pqc_kem_shared_secret_size(kem)) == 0) ? 0 : 2;
        }
    } else if (strcmp(cmd, "decaps") == 0 && argc == 5) {
        pqc_privkey_format_t fmt;
        const char *alg = load_pkcs8(argv[2], &a, &al, NULL, NULL, &fmt, &st);
        if (!alg) {
            rc = 1;
        } else if (!(kem = open_kem(alg))) {
            rc = 3;
        } else if ((c = read_file(argv[3], &bl)) == NULL) {
            rc = 2;
        } else if (bl != pqc_kem_ciphertext_size(kem)) {
            fprintf(stderr, "ciphertext is %u bytes\n", (unsigned)bl);
            rc = 1;
        } else {
            d = malloc(pqc_kem_shared_secret_size(kem));
            st = pqc_kem_decaps(kem, d, c, a);
            rc = st != PQC_OK ? 1 :
                 write_file(argv[4], d, pqc_kem_shared_secret_size(kem)) == 0 ? 0 : 2;
        }
    } else if (strcmp(cmd, "info") == 0 && argc == 3) {
        pqc_privkey_format_t fmt;
        const char *alg = load_pkcs8(argv[2], &a, &al, NULL, NULL, &fmt, &st);
        if (alg) {
            printf("%s %s\n", alg, format_name(fmt));
            rc = 0;
        } else {
            rc = 1;
        }
    } else if (strcmp(cmd, "reencode") == 0 && argc == 5) {
        pqc_privkey_format_t fmt, want = parse_format(argv[3]);
        unsigned char seed[64];
        size_t sl = sizeof seed;
        const char *alg = load_pkcs8(argv[2], &a, &al, seed, &sl, &fmt, &st);
        if (!want) goto usage;
        if (!alg) {
            rc = 1;
        } else {
            size_t dl = 0;
            st = pqc_pkcs8_encode(alg, want, sl ? seed : NULL, sl, a, al,
                                  NULL, 0, NULL, &dl);
            if (st == PQC_OK) {
                c = malloc(dl);
                st = pqc_pkcs8_encode(alg, want, sl ? seed : NULL, sl, a, al,
                                      NULL, 0, c, &dl);
            }
            rc = st != PQC_OK ? 1 : write_file(argv[4], c, dl) == 0 ? 0 : 2;
        }
    } else if (strcmp(cmd, "seedkeys") == 0 && argc == 6) {
        unsigned char *seed;
        if (!(kem = open_kem(argv[2]))) return 3;
        seed = read_file(argv[3], &al);
        if (!seed) goto usage;
        a = malloc(pqc_kem_public_key_size(kem));
        b = malloc(pqc_kem_secret_key_size(kem));
        st = pqc_kem_keygen_from_seed(kem, a, b, seed, al);
        free(seed);
        rc = st != PQC_OK ? 1 :
             (write_file(argv[4], a, pqc_kem_public_key_size(kem)) == 0 &&
              write_file(argv[5], b, pqc_kem_secret_key_size(kem)) == 0) ? 0 : 2;
    } else if (strcmp(cmd, "encaps-raw") == 0 && argc == 6) {
        if (!(kem = open_kem(argv[2]))) return 3;
        a = read_file(argv[3], &al);
        if (!a) goto usage;
        if (al != pqc_kem_public_key_size(kem)) {
            rc = 1;
        } else {
            c = malloc(pqc_kem_ciphertext_size(kem));
            d = malloc(pqc_kem_shared_secret_size(kem));
            st = pqc_kem_encaps(kem, c, d, a);
            rc = st != PQC_OK ? 1 :
                 (write_file(argv[4], c, pqc_kem_ciphertext_size(kem)) == 0 &&
                  write_file(argv[5], d, pqc_kem_shared_secret_size(kem)) == 0) ? 0 : 2;
        }
    } else if (strcmp(cmd, "decaps-raw") == 0 && argc == 6) {
        if (!(kem = open_kem(argv[2]))) return 3;
        a = read_file(argv[3], &al);
        c = read_file(argv[4], &bl);
        if (!a || !c) goto usage;
        if (al != pqc_kem_secret_key_size(kem) || bl != pqc_kem_ciphertext_size(kem)) {
            rc = 1;
        } else {
            d = malloc(pqc_kem_shared_secret_size(kem));
            st = pqc_kem_decaps(kem, d, c, a);
            rc = st != PQC_OK ? 1 :
                 write_file(argv[5], d, pqc_kem_shared_secret_size(kem)) == 0 ? 0 : 2;
        }
    } else {
        goto usage;
    }

    if (rc == 1 && st != PQC_OK)
        fprintf(stderr, "%s: %s\n", cmd, pqc_status_string(st));
    free(a); free(b); free(c); free(d);
    pqc_kem_free(kem);
    return rc;

usage:
    fprintf(stderr, "usage: see tests/interop/pqc_kem_tool.c\n");
    free(a); free(b); free(c); free(d);
    pqc_kem_free(kem);
    return 2;
}
